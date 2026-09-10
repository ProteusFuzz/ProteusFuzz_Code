#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
import subprocess
import shutil
import sys
import multiprocessing
from typing import List, Dict, Tuple, Optional
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
import time
import threading
import re
import signal
import atexit 

# For Python 3.11+
try:
    import tomllib
# For Python < 3.11, requires 'pip install toml'
except ImportError:
    try:
        import toml as tomllib
    except ImportError:
        print("Error: Please install 'toml' library first (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

"""
Automated Fuzzing Seed Generator
"""

# ========================= Data Classes =========================

from dataclasses import dataclass

@dataclass
class TaskResult:
    """Task execution result"""
    block_idx: int
    function_name: str
    success: bool
    message: str
    seeds_generated: int = 0
    coverage_achieved: bool = False
    verbose_output: str = ""  
    llm_calls: int = 0  
    llm_retries: int = 0  

# ========================= Global Configuration =========================

class Config:
    """Global configuration class"""
    BASE_DIR = ""
    ERROR_LIST = ""
    GENERATE_SCRIPT = "./generate_seed_main.py"
    COVERAGE_SCRIPT = "./seed_coverage.sh"
    CHECK_SCRIPT = "./check_line.py"
    TOKEN_LOG_PATH = ""
    config_dict = {}

    # Thread-safe file write lock
    error_lock = threading.Lock()
    token_lock = threading.Lock()

    # Process pool and subprocess management
    executor = None
    active_processes = set()
    process_lock = threading.Lock()
    shutdown_flag = threading.Event()

# ========================= 1. Configuration Loading =========================

def load_config(config_path: Path = Path("config.toml")) -> dict:
    """Load configuration from the specified TOML file path."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(config_path, "rb") as f:
        return tomllib.load(f)

# ========================= 2. Common Utility Functions =========================

def init_directories():
    """Initialize necessary directory structure"""
    os.makedirs(Config.BASE_DIR, exist_ok=True)
    error_dir = os.path.dirname(Config.ERROR_LIST)
    os.makedirs(error_dir, exist_ok=True)
    if not os.path.exists(Config.ERROR_LIST):
        Path(Config.ERROR_LIST).touch()

def run_command(command: List[str], cwd: Optional[str] = None, timeout: int = 1500) -> Tuple[int, str]:
    """
    Execute command and return exit code with merged output (stdout + stderr)
    Supports process tracking and forced termination
    """
    process = None
    try:
        # Check if shutdown signal received
        if Config.shutdown_flag.is_set():
            return -1, "Process was actively terminated"

        # Use Popen for process tracking
        process = subprocess.Popen(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            preexec_fn=os.setsid  # Create new process group for group termination
        )

        # Register active process
        with Config.process_lock:
            Config.active_processes.add(process.pid)

        try:
            stdout, _ = process.communicate(timeout=timeout)
            returncode = process.returncode
        finally:
            # Remove from active processes set
            with Config.process_lock:
                Config.active_processes.discard(process.pid)

        return returncode, stdout

    except subprocess.TimeoutExpired:
        if process:
            try:
                # Terminate entire process group
                os.killpg(os.getpgid(process.pid), signal.SIGTERM)
                process.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                except Exception:
                    pass
            finally:
                with Config.process_lock:
                    Config.active_processes.discard(process.pid)
        return -1, f"Command execution timeout ({timeout} seconds)"

    except Exception as e:
        if process:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            except Exception:
                pass
            finally:
                with Config.process_lock:
                    Config.active_processes.discard(process.pid)
        return -1, f"Command execution failed: {str(e)}"

def get_generated_seed(output: str) -> str:
    """
    Extract generated seed filename from generate_seed_main.py output.
    Prefer parsing structured JSON, fallback to text matching, compatible with monitor-inserted extra logs.
    """
    if not output:
        return ""

    lines = [line.strip() for line in output.strip().splitlines() if line.strip()]

    # Structured parsing (trailing JSON line)
    for line in reversed(lines):
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue

        if isinstance(payload, dict):
            seed_path = payload.get("seed_path") or payload.get("seed_file")
            if seed_path:
                return str(seed_path).strip()

    # Fallback to SEED_FILE_PATH identifier
    seed_pattern = re.compile(r"SEED_FILE_PATH:([^\s]+)")
    for line in reversed(lines):
        match = seed_pattern.search(line)
        if match:
            seed_path = match.group(1)
            # Monitor logs often append [prefix] after path, need to truncate
            seed_path = seed_path.split("[", 1)[0]
            seed_path = seed_path.strip().strip('\'"')
            if seed_path:
                return seed_path

    # Fallback to "saved to" legacy format
    legacy_pattern = re.compile(r"saved to:\s*(/[^ \t\r\n\[]+)")
    for line in reversed(lines):
        match = legacy_pattern.search(line)
        if match:
            seed_path = match.group(1)
            seed_path = seed_path.split("[", 1)[0].strip()
            if seed_path:
                return seed_path

    return ""

def get_start_line(line_str: str) -> str:
    """Get starting line number"""
    return line_str.strip().split("-", 1)[0].strip()

def predict_seed_filename(block: Dict, chain_index: int, block_idx: int) -> str:
    """Predict seed filename"""
    target_func = block.get("function", "unknown_target")
    target_func_safe = "".join(c if c.isalnum() else '_' for c in target_func)
    example_driver_name = "no_driver"

    api_call_chains_obj = block.get("api_call_chains", {})
    api_call_chains_flat = [chain for v in api_call_chains_obj.values() if isinstance(v, list) for chain in v]

    if chain_index < len(api_call_chains_flat):
        selected_chain_str = api_call_chains_flat[chain_index]
        chain_components = [s.strip() for s in selected_chain_str.split("->") if s.strip()]

        if len(chain_components) == 1:
            details = [d for d in block.get("calling_functions_details", [])
                       if d.get("function") == chain_components[0]]
            if not details:
                details = [block] if block.get("function") == chain_components[0] else []
        else:
            details = [d for d in block.get("calling_functions_details", [])
                       if d.get("function") == chain_components[0]]

        if details:
            first_chain_func_details = details[0]
            driver_paths = first_chain_func_details.get("matched_fuzz_drivers", [])
            if driver_paths:
                example_driver_name = os.path.basename(driver_paths[0]).split('.')[0]

    return f"block{block_idx}_{target_func_safe}_{example_driver_name}_chain{chain_index}"

def parse_check_result(output: str) -> Tuple[int, int]:
    """
    Parse check_line.py output:
      Total lines to check: <total>
      Lines covered: <covered>
    """
    total, covered = 0, 0
    for line in output.splitlines():
        if line.startswith("Total lines to check:"):
            try:
                total = int(line.split(":")[-1].strip())
            except Exception:
                pass
        elif line.startswith("Lines covered:"):
            try:
                covered = int(line.split(":")[-1].strip())
            except Exception:
                pass
    return covered, total

def safe_write_error(message: str):
    """Thread-safe error log writing"""
    with Config.error_lock:
        with open(Config.ERROR_LIST, "a", encoding="utf-8") as f:
            f.write(message)

def count_llm_calls_from_output(output: str) -> Tuple[int, int]:
    """
    Count LLM calls from subprocess output
    Returns: (total calls, retry count)
    """
    call_count = 0
    retry_count = 0
    for line in output.splitlines():
        if "Calling LLM API" in line:
            call_count += 1
            if "[Retry" in line:
                retry_count += 1
    return call_count, retry_count

# ========================= Signal Handling and Cleanup =========================

def cleanup_processes():
    """Cleanup all active child processes"""
    print("\nCleaning up all child processes...")

    # Set shutdown flag
    Config.shutdown_flag.set()

    # Terminate process pool
    if Config.executor:
        try:
            print("  - Shutting down process pool...")
            Config.executor.shutdown(wait=False, cancel_futures=True)
        except Exception as e:
            print(f"  - Error shutting down process pool: {e}")

    # Terminate all active child processes
    with Config.process_lock:
        active_pids = list(Config.active_processes)

    if active_pids:
        print(f"  - Found {len(active_pids)} active child processes, terminating...")
        for pid in active_pids:
            try:
                # Try to terminate process group
                os.killpg(os.getpgid(pid), signal.SIGTERM)
                print(f"    - Sent SIGTERM to process group {pid}")
            except ProcessLookupError:
                # Process no longer exists
                pass
            except Exception as e:
                print(f"    - Failed to terminate process {pid}: {e}")
                try:
                    # Try force kill
                    os.killpg(os.getpgid(pid), signal.SIGKILL)
                except Exception:
                    pass

        # Wait for processes to terminate
        time.sleep(1)

        # Check again and force kill remaining processes
        for pid in active_pids:
            try:
                os.killpg(os.getpgid(pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            except Exception:
                pass

    print("Cleanup completed")

def signal_handler(signum, frame):
    """Signal handler for Ctrl+C and other signals"""
    sig_name = signal.Signals(signum).name
    print(f"\n\nReceived signal {sig_name} ({signum}), terminating all processes...")
    cleanup_processes()
    print("Program terminated")
    sys.exit(130)  # Use standard Ctrl+C exit code

def register_signal_handlers():
    """Register signal handlers"""
    signal.signal(signal.SIGINT, signal_handler)   # Ctrl+C
    signal.signal(signal.SIGTERM, signal_handler)  # kill command
    atexit.register(cleanup_processes)             # Cleanup on program exit

# ========================= 3. Coverage-related Utilities =========================

def prepare_cov_driver(base_dir: str, config: dict) -> bool:
    """
    Copy [inputs].cov_driver to BASE_DIR/cov/cov_synthesized_driver
    """
    try:
        cov_src = config["inputs"]["cov_driver"]
    except KeyError:
        print("[ERROR] Config missing [inputs].cov_driver path")
        return False

    if not os.path.isfile(cov_src):
        print(f"[ERROR] cov_driver binary not found: {cov_src}")
        return False

    cov_dir = os.path.join(base_dir, "cov")
    os.makedirs(cov_dir, exist_ok=True)
    cov_dst = os.path.join(cov_dir, "cov_synthesized_driver")

    try:
        shutil.copy2(cov_src, cov_dst)
        os.chmod(cov_dst, 0o755)
        print(f"[OK] Coverage driver copied to: {cov_dst}")
        return True
    except Exception as e:
        print(f"[ERROR] Failed to copy cov_driver: {e}")
        return False

def seed_coverage_and_check(base_dir: str, seed_path: str, json_path: str,
                           target_line: str, source_file: str, block_idx: int, current_idx: int) -> Tuple[int, int, str]:
    """
    Call seed_coverage.sh(base_dir, seed_path), then use check_line.py to verify target line coverage.
    Returns (covered, total, lcov_path)
    """
    cov_cmd = ["bash", Config.COVERAGE_SCRIPT, base_dir, seed_path]
    cov_rc, cov_output = run_command(cov_cmd)

    seed_base = os.path.basename(seed_path)
    seed_base = re.sub(r"\s+", "_", seed_base)
    lcov_info = os.path.join(base_dir, "cov", "coverage_output", seed_base, "coverage_total.info")

    if cov_rc != 0 or not os.path.exists(lcov_info):
        return 0, 0, lcov_info

    check_cmd = ["python", Config.CHECK_SCRIPT, json_path, lcov_info, target_line, source_file]
    check_rc, check_output = run_command(check_cmd)

    covered, total = parse_check_result(check_output)
    return covered, total, lcov_info

# ========================= 4. Main Process (Single Block) =========================

def process_block(block: Dict, json_path: str, block_idx: int, verbose: bool = False) -> TaskResult:
    """
    Process single block function (for parallel execution)

    Args:
        block: JSON block data
        json_path: JSON file path
        block_idx: Block index
        verbose: Whether to show detailed output

    Returns:
        TaskResult: Task execution result
    """
    function_name = block["function"]
    output_lines = []
    total_llm_calls = 0
    total_llm_retries = 0
    
    def log(msg: str):
        """Log output message"""
        if verbose:
            print(msg)
        output_lines.append(msg)
    
    try:
        uncovered_lines = block.get("uncovered_lines", [])

        if not uncovered_lines:
            return TaskResult(
                block_idx=block_idx,
                function_name=function_name,
                success=True,
                message="No uncovered lines, skip",
                llm_calls=0,
                llm_retries=0
            )

        target_line = get_start_line(uncovered_lines[0])
        source_file = block.get("file")
        
        if not source_file:
            error_msg = f"Block {function_name} index {block_idx}: Missing 'file' field\n"
            safe_write_error(error_msg)
            return TaskResult(
                block_idx=block_idx,
                function_name=function_name,
                success=False,
                message="Missing 'file' field"
            )

        if total_indices == 0:
            return TaskResult(
                block_idx=block_idx,
                function_name=function_name,
                success=True,
                message="chain_count is 0, no valid call chain"
            )

        partial_coverage_count = 0
        seeds_generated = 0

        for current_idx in range(total_indices):
            log(f"\n===== Processing block '{function_name}' - call chain index {current_idx} =====")

            predicted_filename = predict_seed_filename(block, current_idx, block_idx)
            expected_seed_path = os.path.join(Config.BASE_DIR, predicted_filename)

            # Check if seed already exists
            if os.path.exists(expected_seed_path):
                log(f"[OK] Existing SEED detected: {expected_seed_path}, skipping generation.")
                seed_path = expected_seed_path
            else:
                # Generate new seed
                log("Step 1: Generate Fuzzing SEED...")

                # Check if monitoring is enabled and set environment variables
                prompt_extraction_enabled = os.environ.get('ENABLE_SEED_PROMPT_EXTRACTION', 'false').lower() == 'true'
                result_extraction_enabled = os.environ.get('ENABLE_SEED_RESULT_EXTRACTION', 'false').lower() == 'true'

                if prompt_extraction_enabled or result_extraction_enabled:
                    log(f"Enable seed generation LLM monitoring: prompt extraction={prompt_extraction_enabled}, result extraction={result_extraction_enabled}")
                    # Child process inherits environment variables automatically

                gen_cmd = ["python", Config.GENERATE_SCRIPT, target_line, json_path, str(current_idx), source_file, str(block_idx)]
                gen_rc, gen_output = run_command(gen_cmd)
                log(gen_output)
                
                # Count LLM calls
                calls, retries = count_llm_calls_from_output(gen_output)
                total_llm_calls += calls
                total_llm_retries += retries

                seed_file = get_generated_seed(gen_output)
                # Immediately terminate entire process on 403
                if gen_rc == 42 or "FATAL_LLM_403" in gen_output:
                    print("[ERROR] Detected LLM 403 Forbidden, terminating entire process.")
                    cleanup_processes()
                    sys.exit(42)

                if gen_rc != 0 or not seed_file or not os.path.exists(seed_file):
                    log(f"[ERROR] SEED generation failed for index {current_idx}.")
                    log(f"   - Return code: {gen_rc}")
                    log(f"   - Extracted seed file: '{seed_file}'")
                    log(f"   - File exists: {os.path.exists(seed_file) if seed_file else 'N/A'}")
                    error_msg = f"Block {function_name} index {current_idx}: SEED generation failed (file: {source_file})\n"
                    error_msg += f"Return code: {gen_rc}, seed file: '{seed_file}', file exists: {os.path.exists(seed_file) if seed_file else 'N/A'}\n"
                    error_msg += "--- Detailed output ---\n" + gen_output + "\n----------------\n"
                    safe_write_error(error_msg)
                    continue

                seed_path = os.path.join(Config.BASE_DIR, os.path.basename(seed_file))
                shutil.move(seed_file, seed_path)
                log(f"[OK] SEED moved to: {seed_path}")
                seeds_generated += 1

            # Coverage statistics + check
            log("Step 2: Running coverage statistics...")
            covered, total, _ = seed_coverage_and_check(Config.BASE_DIR, seed_path, json_path, 
                                                        target_line, source_file, block_idx, current_idx)
            log("Step 3: Checking coverage...")

            # Success/failure and disposition strategy
            if total == 0:
                log("[ERROR] No lines to check found, treating as failure.")
                error_dir = os.path.join(Config.BASE_DIR, "error")
                os.makedirs(error_dir, exist_ok=True)
                dest = os.path.join(error_dir, os.path.basename(seed_path))
                try:
                    shutil.move(seed_path, dest)
                    log(f"Moved uncovered/abnormal SEED to: {dest}")
                except Exception as e:
                    log(f"[WARNING] Failed to move to error: {e}")
                continue

            if covered == total:
                log(f"[OK] Fully covered! (covered={covered}, total={total}) Ending current block.")
                return TaskResult(
                    block_idx=block_idx,
                    function_name=function_name,
                    success=True,
                    message=f"Fully covered (covered={covered}, total={total})",
                    seeds_generated=seeds_generated,
                    coverage_achieved=True,
                    verbose_output="\n".join(output_lines),
                    llm_calls=total_llm_calls,
                    llm_retries=total_llm_retries
                )
            elif covered > 0:
                partial_coverage_count += 1
                log(f"Partially covered (covered={covered}, total={total}), accumulated partial coverage {partial_coverage_count}/3.")
                if partial_coverage_count >= 3:
                    log("[OK] Reached 3 partial coverages, ending current block.")
                    return TaskResult(
                        block_idx=block_idx,
                        function_name=function_name,
                        success=True,
                        message=f"Reached 3 partial coverages",
                        seeds_generated=seeds_generated,
                        coverage_achieved=True,
                        verbose_output="\n".join(output_lines),
                        llm_calls=total_llm_calls,
                        llm_retries=total_llm_retries
                    )
            else:
                log("[ERROR] Target line not covered.")
                error_dir = os.path.join(Config.BASE_DIR, "error")
                os.makedirs(error_dir, exist_ok=True)
                dest = os.path.join(error_dir, os.path.basename(seed_path))
                try:
                    shutil.move(seed_path, dest)
                    log(f"Moved uncovered SEED to: {dest}")
                except Exception as e:
                    log(f"[WARNING] Failed to move to error: {e}")

        log(f"Block '{function_name}' all call chains processed.")
        return TaskResult(
            block_idx=block_idx,
            function_name=function_name,
            success=True,
            message="All call chains processed",
            seeds_generated=seeds_generated,
            verbose_output="\n".join(output_lines),
            llm_calls=total_llm_calls,
            llm_retries=total_llm_retries
        )
        
    except Exception as e:
        error_msg = f"Block {function_name} index {block_idx}: Processing exception - {str(e)}\n"
        safe_write_error(error_msg)
        return TaskResult(
            block_idx=block_idx,
            function_name=function_name,
            success=False,
            message=f"Processing exception: {str(e)}",
            verbose_output="\n".join(output_lines)
        )

# ========================= 5. Progress Display =========================

class ProgressTracker:
    """Simple progress tracker"""
    def __init__(self, total: int, verbose: bool = False):
        self.total = total
        self.completed = 0
        self.lock = threading.Lock()
        self.verbose = verbose
        self.total_llm_calls = 0
        self.total_llm_retries = 0
        
    def update(self, result: TaskResult):
        with self.lock:
            self.completed += 1
            self.total_llm_calls += result.llm_calls
            self.total_llm_retries += result.llm_retries

            status = "[OK]" if result.success else "[FAIL]"
            print(f"{status} [{self.completed}/{self.total}] Block {result.block_idx}: {result.function_name} - {result.message}")

            # If verbose mode enabled, print detailed output
            if self.verbose and result.verbose_output:
                print("\n--- Detailed Output ---")
                print(result.verbose_output)
                print("--- Output End ---\n")

# ========================= 6. Token Statistics =========================

def collect_token_stats() -> Tuple[int, int, int, int, int, int]:
    """
    Collect token usage statistics
    Returns: (prompt_tokens, completion_tokens, total_tokens, llm_calls, retries, errors)
    """
    total_prompt = total_completion = total_total = 0
    llm_calls = retries = errors = 0
    
    if not os.path.exists(Config.TOKEN_LOG_PATH):
        return 0, 0, 0, 0, 0, 0
    
    try:
        with open(Config.TOKEN_LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    if rec.get("type") == "summary":
                        continue
                    
                    u = rec.get("usage", {})
                    total_prompt += int(u.get("prompt_tokens", 0) or 0)
                    total_completion += int(u.get("completion_tokens", 0) or 0)
                    total_total += int(u.get("total_tokens", 0) or 0)

                    # Count call types
                    call_type = rec.get("call_type", "normal")
                    if call_type == "normal":
                        llm_calls += 1
                    elif call_type == "retry":
                        llm_calls += 1
                        retries += 1
                    elif call_type == "error":
                        errors += 1
                        
                except Exception:
                    continue
    except Exception as e:
        print(f"[WARNING] Failed to read token log: {e}")
    
    return total_prompt, total_completion, total_total, llm_calls, retries, errors

def save_token_summary(prompt: int, completion: int, total: int, calls: int, retries: int, errors: int):
    """Save token statistics summary"""
    try:
        with Config.token_lock:
            with open(Config.TOKEN_LOG_PATH, "a", encoding="utf-8") as f:
                summary_rec = {
                    "ts": int(time.time()),
                    "type": "summary",
                    "usage": {
                        "prompt_tokens": prompt,
                        "completion_tokens": completion,
                        "total_tokens": total
                    },
                    "statistics": {
                        "llm_calls": calls,
                        "retries": retries,
                        "errors": errors
                    }
                }
                f.write(json.dumps(summary_rec, ensure_ascii=False) + "\n")
    except Exception as e:
        print(f"[WARNING] Failed to write token summary record: {e}")

# ========================= 7. Main Program =========================

def main(start_block: int = 0, num_workers: Optional[int] = None, verbose: bool = False):
    """
    Main function

    Args:
        start_block: Starting block index
        num_workers: Number of parallel worker processes, defaults to CPU core count / 4
        verbose: Whether to show detailed output
    """
    # Register signal handlers
    register_signal_handlers()

    # Set parallel core count
    if num_workers is None:
        num_workers = max(1, multiprocessing.cpu_count() // 4)

    print(f"Using {num_workers} parallel processes")
    print("Press Ctrl+C to safely terminate all processes at any time")

    try:
        # Load configuration
        config = load_config(Path("config.toml"))
        print("[OK] Config file loaded successfully.")

        Config.BASE_DIR = config['next_round']['new_seeds_dir']
        Config.config_dict = config
        output_dir = config['general']['output_dir']
        json_path = Path(output_dir) / "get_info_for_LLM.json"
        
        if not prepare_cov_driver(Config.BASE_DIR, config):
            print("[ERROR] Cannot prepare cov_driver, exiting.")
            sys.exit(1)

        # Set token log
        token_dir = os.path.join(Config.BASE_DIR, "token")
        os.makedirs(token_dir, exist_ok=True)
        Config.TOKEN_LOG_PATH = os.path.join(token_dir, "token_usage.jsonl")
        os.environ["TOKEN_LOG"] = Config.TOKEN_LOG_PATH
        print(f"  - Token log: {Config.TOKEN_LOG_PATH}")

        # Set error log
        error_dir = os.path.join(Config.BASE_DIR, "error")
        Config.ERROR_LIST = os.path.join(error_dir, "error_list.txt")

        if not json_path.is_file():
            raise FileNotFoundError(f"Input JSON file not found: {json_path}")

        print(f"  - Seed output directory (BASE_DIR): {Config.BASE_DIR}")
        print(f"  - Input JSON file: {json_path}")

    except (FileNotFoundError, KeyError) as e:
        print(f"\n[ERROR] {e}", file=sys.stderr)
        print("   Please ensure config.toml exists and contains required configuration.", file=sys.stderr)
        sys.exit(1)

    init_directories()

    # Load JSON data
    with open(json_path, "r", encoding="utf-8") as f:
        blocks = json.load(f)

    total_blocks = len(blocks)
    if not (0 <= start_block < total_blocks):
        print(f"[WARNING] Invalid starting block index {start_block} (total blocks {total_blocks}), starting from block 0.")
        start_block = 0

    blocks_to_process = blocks[start_block:]
    print(f"\nStarting to process {len(blocks_to_process)} blocks (from index {start_block})")
    if verbose:
        print("Verbose output mode enabled\n")
    else:
        print()

    # Create progress tracker
    progress = ProgressTracker(len(blocks_to_process), verbose=verbose)

    # Collect results
    results = []
    start_time = time.time()

    # Parallel processing
    try:
        Config.executor = ProcessPoolExecutor(max_workers=num_workers)
        executor = Config.executor

        # Submit all tasks
        future_to_block = {
            executor.submit(process_block, block, str(json_path), start_block + idx, verbose): (block, idx)
            for idx, block in enumerate(blocks_to_process)
        }

        # Collect results
        for future in as_completed(future_to_block):
            # Check if shutdown signal received
            if Config.shutdown_flag.is_set():
                print("\n[WARNING] Shutdown signal detected, stopping new results...")
                break

            try:
                result = future.result(timeout=5)
                results.append(result)
                progress.update(result)
            except Exception as e:
                block, idx = future_to_block[future]
                print(f"[ERROR] Block {idx} ({block.get('function', 'unknown')}) processing exception: {e}")

    except KeyboardInterrupt:
        print("\n\n[WARNING] Ctrl+C detected, terminating all processes...")
        cleanup_processes()
        sys.exit(130)

    finally:
        # Ensure process pool is closed
        if Config.executor:
            try:
                Config.executor.shutdown(wait=True, cancel_futures=True)
            except Exception:
                pass

    elapsed_time = time.time() - start_time

    # Output statistics
    print("\n" + "="*70)
    print("Processing Complete Statistics")
    print("="*70)

    success_count = sum(1 for r in results if r.success)
    total_seeds = sum(r.seeds_generated for r in results)

    print(f"  - Total blocks: {len(blocks_to_process)}")
    print(f"  - Successfully processed: {success_count}")
    print(f"  - Seeds generated: {total_seeds}")
    print(f"  - Total time: {elapsed_time:.2f} seconds")
    print(f"  - Average per block: {elapsed_time/len(blocks_to_process):.2f} seconds")

    print(f"\nResults:")
    print(f"  - Generated/retained seeds at: {Config.BASE_DIR}")
    print(f"  - Uncovered/abnormal seeds at: {os.path.join(Config.BASE_DIR, 'error')}")
    print(f"  - Error list: {Config.ERROR_LIST}")

    # Token statistics
    try:
        prompt, completion, total, llm_calls, retries, errors = collect_token_stats()

        # Add statistics collected from progress tracker
        # if progress.total_llm_calls > 0:
        #     print(f"\nLLM Call Statistics (from output parsing):")
        #     print(f"   - Total calls: {progress.total_llm_calls}")
        #     print(f"   - Retry count: {progress.total_llm_retries}")

        if total > 0:
            print(f"\nLLM Token Usage Statistics:")
            print(f"   - Prompt tokens     : {prompt:,}")
            print(f"   - Completion tokens : {completion:,}")
            print(f"   - Total tokens      : {total:,}")

            if llm_calls > 0:
                print(f"\nLLM Call Details (from token log):")
                print(f"   - Total calls        : {llm_calls}")
                print(f"   - Retry count        : {retries}")
                print(f"   - Error count        : {errors}")

            save_token_summary(prompt, completion, total, llm_calls, retries, errors)
        else:
            print("\nNo token usage records found")
    except Exception as e:
        print(f"[WARNING] Failed to collect token statistics: {e}")

    print("="*70)

if __name__ == "__main__":
    start_block = 0
    num_workers = None
    verbose = False

    # Parse command line arguments
    i = 1
    while i < len(sys.argv):
        if sys.argv[i] == "--start-block" and i + 1 < len(sys.argv):
            try:
                start_block = int(sys.argv[i + 1])
                i += 2
            except ValueError:
                print(f"[WARNING] Invalid starting block index value: {sys.argv[i + 1]}")
                i += 2
        elif sys.argv[i] == "--workers" and i + 1 < len(sys.argv):
            try:
                num_workers = int(sys.argv[i + 1])
                if num_workers < 1:
                    print(f"[WARNING] Worker process count must be >= 1, using default")
                    num_workers = None
                i += 2
            except ValueError:
                print(f"[WARNING] Invalid worker process count: {sys.argv[i + 1]}")
                i += 2
        elif sys.argv[i] in ["--verbose", "-v"]:
            verbose = True
            i += 1
        else:
            i += 1

    main(start_block, num_workers, verbose)
