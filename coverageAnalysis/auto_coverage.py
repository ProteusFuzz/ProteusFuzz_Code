#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
import subprocess
import shutil
import sys
import re
from typing import List, Dict, Set, Optional, Tuple
from pathlib import Path
from multiprocessing import Pool, current_process, Manager
import signal
import time
import fcntl
import psutil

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
Automated fuzz driver generation + coverage validation tool
"""

# ========================= 1. Configuration Loading =========================

def load_config(config_path: Path = Path("config.toml")) -> dict:
    """Load configuration from the specified TOML file path."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    with open(config_path, "rb") as f:
        return tomllib.load(f)


def detect_driver_language(entry_driver_path: str) -> str:
    """
    Detect driver type based on entry driver file extension
    :param entry_driver_path: Entry driver file path
    :return: 'c' or 'cpp'
    """
    if not entry_driver_path:
        print("⚠️ entry_driver_path not specified in config, defaulting to C language")
        return 'c'

    ext = Path(entry_driver_path).suffix.lower()
    if ext in ['.cpp', '.cc', '.cxx', '.c++']:
        print(f"✅ Detected C++ driver type (extension: {ext})")
        return 'cpp'
    elif ext in ['.c']:
        print(f"✅ Detected C driver type (extension: {ext})")
        return 'c'
    else:
        print(f"⚠️ Unrecognized extension '{ext}', defaulting to C language")
        return 'c'


# --- Global variables, to be initialized via TOML config in main function ---
BASE_DIR = ""
ERROR_LIST = ""
COVERAGE_LIST = ""
PROGRESS_FILE = ""

# Fixed script absolute paths
SCRIPT_DIR = Path(__file__).resolve().parent
GENERATE_SCRIPT = str((SCRIPT_DIR / "generate_harness_main.py").resolve())
COVERAGE_SCRIPT = str((SCRIPT_DIR / "run_coverage.sh").resolve())
CHECK_SCRIPT    = str((SCRIPT_DIR / "check_line.py").resolve())

# Sanitize retry quota
MAX_COMPILE_SANITIZE = 3
MAX_RUNTIME_SANITIZE = 2
MAX_TOTAL_SANITIZE = 5
RUNTIME_SANITIZE_TYPES = {"asan", "ubsan"}
ASAN_LOG_HINTS = [
    "addresssanitizer",
    "asan runtime error",
    "asan: deadly signal",
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "heap-use-after-free",
    "stack-use-after-return",
    "global-buffer-overflow",
    "use-after-free",
]
UBSAN_LOG_HINTS = [
    "undefinedbehaviorsanitizer",
    "ubsan",
    "unsigned-integer-overflow",
    "signed-integer-overflow",
    "invalid value for type",
    "load of value",
]

# Global variable to track current subprocess
current_subprocess = None

# ========================= 2. Progress Management =========================

def load_progress(progress_file: str) -> Tuple[Set[int], Dict[int, str]]:
    """
    Load completed block records
    Returns:
        completed_blocks: Set of completed block indices
        driver_failed_blocks: Blocks marked as driver_failed with their messages

    Progress file format:
    block_idx:timestamp:status:message

    Example:
    0:1704067200:completed:full coverage
    1:1704067240:completed:>=3 partial coverage
    """
    completed_blocks: Set[int] = set()
    driver_failed_blocks: Dict[int, str] = {}
    last_status: Dict[int, Tuple[str, str]] = {}
    if not os.path.exists(progress_file):
        return completed_blocks, driver_failed_blocks
    
    try:
        with open(progress_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    # Split at most 3 times, preserve message integrity (prevent parsing errors from colons in message)
                    parts = line.split(":", 3)
                    if len(parts) < 3:
                        continue
                    block_idx = int(parts[0])
                    status = parts[2].strip()
                    message = parts[3] if len(parts) >= 4 else ""
                    last_status[block_idx] = (status, message)
                except (ValueError, IndexError):
                    continue
    except Exception as e:
        print(f"⚠️ Failed to load progress file: {e}")

    for block_idx, (status, message) in last_status.items():
        if status == "completed":
            completed_blocks.add(block_idx)
        elif status == "driver_failed":
            driver_failed_blocks[block_idx] = message
            print(f"⚠️  Block {block_idx} driver generation failed previously (details: {message})")

    return completed_blocks, driver_failed_blocks


def record_block_progress(progress_file: str, block_idx: int, status: str, message: str = ""):
    """
    Record block processing progress (thread-safe, using file lock)

    :param progress_file: Progress file path
    :param block_idx: Block index
    :param status: Status - 'completed' or 'started'
    :param message: Additional message, e.g., "full coverage" or ">=3 partial coverage"
    """
    try:
        with open(progress_file, "a", encoding="utf-8") as f:
            # Use file lock to ensure safe multi-process writes
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                timestamp = int(time.time())
                f.write(f"{block_idx}:{timestamp}:{status}:{message}\n")
                f.flush()
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    except Exception as e:
        print(f"⚠️ Failed to record progress: {e}")


# ========================= 3. Core Logic Functions  =========================

def init_directories():
    os.makedirs(BASE_DIR, exist_ok=True)
    for f in [ERROR_LIST, COVERAGE_LIST, PROGRESS_FILE]:
        if not os.path.exists(f):
            Path(f).touch()


def terminate_subprocess_tree(pid: int):
    """Terminate process and all its child processes"""
    try:
        parent = psutil.Process(pid)
        children = parent.children(recursive=True)

        # First terminate all child processes
        for child in children:
            try:
                child.terminate()
            except psutil.NoSuchProcess:
                pass

        # Wait a short time
        gone, alive = psutil.wait_procs(children, timeout=3)

        # Force kill remaining alive processes
        for p in alive:
            try:
                p.kill()
            except psutil.NoSuchProcess:
                pass

        # Finally terminate the parent process
        try:
            parent.terminate()
            parent.wait(timeout=3)
        except psutil.TimeoutExpired:
            parent.kill()
        except psutil.NoSuchProcess:
            pass

    except psutil.NoSuchProcess:
        pass
    except Exception as e:
        print(f"⚠️ Failed to terminate process tree: {e}")


def run_command(command: List[str], cwd=None, timeout=4000) -> (int, str):
    """Execute command and return exit code and merged output (stdout + stderr)"""
    global current_subprocess
    try:
        # Use Popen to track process
        current_subprocess = subprocess.Popen(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            preexec_fn=os.setsid  # Create new process group
        )

        try:
            stdout, _ = current_subprocess.communicate(timeout=timeout)
            returncode = current_subprocess.returncode
            current_subprocess = None
            return returncode, stdout
        except subprocess.TimeoutExpired:
            # Timeout, kill entire process group
            try:
                pgid = os.getpgid(current_subprocess.pid)
                os.killpg(pgid, signal.SIGTERM)
                time.sleep(1)
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    pass  # Process already terminated
            except (ProcessLookupError, OSError) as e:
                print(f"⚠️ Failed to clean up timed-out process: {e}", file=sys.stderr)
            current_subprocess = None
            return -1, f"Command execution timed out ({timeout} seconds)"

    except Exception as e:
        current_subprocess = None
        return -1, f"Command execution failed: {str(e)}"


def truncate_log(log_text: str, limit: int = 8000) -> str:
    """Truncate overly long logs, keeping head and tail content to avoid passing huge context to LLM"""
    if not log_text:
        return ""
    if len(log_text) <= limit:
        return log_text
    half = limit // 2
    return f"{log_text[:half]}\n...<log truncated>...\n{log_text[-half:]}"


def detect_runtime_sanitizer_from_log(log_text: str) -> Optional[str]:
    """Roughly detect if ASan/UBSan keywords are present based on output text"""
    if not log_text:
        return None
    log_lower = log_text.lower()
    if any(keyword in log_lower for keyword in UBSAN_LOG_HINTS):
        return "ubsan"
    if any(keyword in log_lower for keyword in ASAN_LOG_HINTS):
        return "asan"
    return None


def normalize_payload_sanitizer_type(payload: Dict) -> str:
    """
    Normalize type/stage/prompt_hint in payload to ensure runtime errors don't degrade to compile errors
    """
    tokens = []
    for key in ("type", "stage", "prompt_hint"):
        value = payload.get(key)
        if value:
            tokens.append(str(value).strip().lower())
    combined = " ".join(tokens)
    if "compile" in combined or "build" in combined:
        return "compile"
    if "ubsan" in combined or "undefinedbehavior" in combined:
        return "ubsan"
    if "asan" in combined or "runtime" in combined or "addresssanitizer" in combined:
        return "asan"
    detected = detect_runtime_sanitizer_from_log(payload.get("log", ""))
    if detected:
        return detected
    # Default to ASan to avoid misusing compile hints
    return "asan"


def extract_sanitizer_payload(log_text: str) -> Optional[Dict]:
    """Parse sanitizer JSON payload from run_coverage output"""
    if not log_text:
        return None
    begin = "__ASAN_RUNTIME_ERROR_BEGIN__"
    end = "__ASAN_RUNTIME_ERROR_END__"
    start = log_text.find(begin)
    if start == -1:
        return None
    start += len(begin)
    end_idx = log_text.find(end, start)
    if end_idx == -1:
        return None
    payload_str = log_text[start:end_idx].strip()
    if not payload_str:
        return None
    try:
        payload = json.loads(payload_str)
        if isinstance(payload, dict):
            payload.setdefault("type", "asan")
            return payload
    except json.JSONDecodeError:
        return {"type": "asan", "log": truncate_log(payload_str)}
    return None


def classify_cov_failure(cov_rc: int, cov_output: str) -> (Optional[str], Optional[Dict]):
    """Determine failure type based on run_coverage output"""
    payload = extract_sanitizer_payload(cov_output)
    if payload or cov_rc == 3:
        if not payload:
            payload = {"type": "asan", "log": truncate_log(cov_output)}
        sanitizer_type = normalize_payload_sanitizer_type(payload)
        payload["type"] = sanitizer_type
        if sanitizer_type in RUNTIME_SANITIZE_TYPES:
            payload.setdefault("stage", "runtime")
            payload.setdefault("prompt_hint", "runtime")
        return sanitizer_type, payload

    detected_type = detect_runtime_sanitizer_from_log(cov_output)
    if detected_type:
        return detected_type, {
            "type": detected_type,
            "stage": "runtime",
            "prompt_hint": "runtime",
            "log": truncate_log(cov_output),
        }

    if cov_output and "Driver compilation error" in cov_output:
        return "compile", {"type": "compile", "log": truncate_log(cov_output)}

    return None, None


def get_generated_driver(output: str) -> str:
    """
    Extract driver file path:
    1. Prefer parsing last line JSON (structured output)
    2. Fall back to matching fixed-format text log
    """
    if not output:
        return ""

    lines = [line.strip() for line in output.strip().splitlines() if line.strip()]

    # Structured parsing (JSON)
    for line in reversed(lines):
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue

        if isinstance(payload, dict):
            driver_path = payload.get("driver_path") or payload.get("fuzz_driver_path")
            if driver_path:
                return str(driver_path).strip()

    # Text parsing (legacy output compatibility)
    pattern = re.compile(
        r"✅\s*Fuzz\s+driver\s+saved to:\s*((?:[^\s\[\r\n]*/)*driver_[^\s\[\r\n]+?\.(?:c|cc|cpp|cxx|c\+\+))",
        re.IGNORECASE,
    )
    for line in reversed(lines):
        match = pattern.search(line)
        if match:
            driver_path = match.group(1).strip()
            if driver_path:
                return driver_path

    return ""

def parse_check_result(output: str) -> (int, int):
    total, covered = 0, 0
    for line in output.splitlines():
        if line.startswith("Total lines to check:"): total = int(line.split(":")[-1].strip())
        elif line.startswith("Covered lines:"): covered = int(line.split(":")[-1].strip())
    return covered, total

def get_start_line(line_str: str) -> str:
    return line_str.strip().split("-", 1)[0].strip()


def process_block_wrapper(args):
    """Wrapper function for multiprocessing.Pool. Responsible for:
    - Fix inner parallelism
    - SIGINT/SIGTERM handling
    - Read shared stop_flag, skip early if needed
    - Catch exceptions and propagate errors, ensuring main process won't block permanently
    - Clean up current chain directory on exception or termination
    Returns: (block_idx, status, message)
    """
    (block, json_path, block_idx, stop_flag, max_jobs) = args

    # Fix inner concurrency
    os.environ["MAX_JOBS"] = str(max_jobs)

    # Ignore SIGINT signal, let main process handle Ctrl+C
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    # Early check for stop_flag
    if getattr(stop_flag, 'value', 0):
        return (block_idx, "skipped", "global stop flag set")

    function_name_for_cleanup = block.get("function", "")
    current_chain_dir = [None]  # Use list to allow modification in closure

    # Set SIGTERM handler to clean up current chain directory on termination signal
    def cleanup_on_terminate(signum, frame):
        global current_subprocess

        # First terminate currently running subprocess
        if current_subprocess is not None:
            try:
                terminate_subprocess_tree(current_subprocess.pid)
                print(f"\n🔪 [Received signal {signum}] Terminated subprocess tree PID={current_subprocess.pid}", flush=True)
            except Exception as e:
                print(f"\n⚠️ [Received signal {signum}] Failed to terminate subprocess: {e}", flush=True)

        # Clean up current chain directory
        if current_chain_dir[0] and os.path.exists(current_chain_dir[0]):
            try:
                shutil.rmtree(current_chain_dir[0], ignore_errors=True)
                print(f"\n🧹 [Received signal {signum}] Cleaned up chain directory: {current_chain_dir[0]}", flush=True)
            except Exception as e:
                print(f"\n⚠️ [Received signal {signum}] Failed to clean up chain directory: {e}", flush=True)

        sys.exit(1)

    signal.signal(signal.SIGTERM, cleanup_on_terminate)

    # Record block start processing
    record_block_progress(PROGRESS_FILE, block_idx, "started", f"block={function_name_for_cleanup}")

    try:
        return process_block(block, json_path, block_idx, stop_flag, current_chain_dir)
    except SystemExit as e:
        msg = f"Block {block_idx} process exited: {e}"
        try:
            with open(ERROR_LIST, "a", encoding="utf-8") as f:
                f.write(msg + "\n")
        except Exception:
            pass
        # Also clean up chain directory on SystemExit
        if current_chain_dir[0] and os.path.exists(current_chain_dir[0]):
            shutil.rmtree(current_chain_dir[0], ignore_errors=True)
        return (block_idx, "error", msg)
    except (ValueError, IOError, OSError, subprocess.SubprocessError) as e:
        # Catch known business exceptions
        import traceback
        tb = traceback.format_exc()
        msg = f"Block {block_idx} processing failed: {e}\n{tb}"
        try:
            with open(ERROR_LIST, "a", encoding="utf-8") as f:
                f.write(msg + "\n")
        except Exception:
            pass
        # Also clean up chain directory on Exception
        if current_chain_dir[0] and os.path.exists(current_chain_dir[0]):
            shutil.rmtree(current_chain_dir[0], ignore_errors=True)
        return (block_idx, "error", str(e))
    except Exception as e:
        # Unexpected exception - don't catch, let it propagate or cause process exit
        # This prevents masking serious errors
        import traceback
        tb = traceback.format_exc()
        print(f"❌ [Block {block_idx}] Unexpected exception: {e}\n{tb}", file=sys.stderr)
        if current_chain_dir[0] and os.path.exists(current_chain_dir[0]):
            shutil.rmtree(current_chain_dir[0], ignore_errors=True)
        raise


def process_block(block: Dict, json_path: str, block_idx: int,
                  stop_flag, current_chain_dir):
    function_name = block.get("function")
    main_dir = os.path.join(BASE_DIR, f"{function_name}_{block_idx}")
    uncovered_lines = block.get("uncovered_lines", [])
    
    proc_id = f"[P{current_process()._identity[0] if current_process()._identity else 0}]" if current_process()._identity else "[Main]"

    if getattr(stop_flag, 'value', 0):
        print(f"{proc_id} ℹ️  Global stop flag set, skipping block {function_name} (#{block_idx})")
        return (block_idx, "skipped", "global stop flag set")

    if not uncovered_lines:
        print(f"{proc_id} ⚠️  Block {function_name} has no uncovered lines, skipping.")
        return (block_idx, "skipped", "no uncovered lines")
    target_line = get_start_line(uncovered_lines[0])

    source_file = block.get("file")
    if not source_file:
        print(f"{proc_id} ❌ Block '{function_name}' (index {block_idx}) missing 'file' field, cannot continue.")
        with open(ERROR_LIST, "a", encoding="utf-8") as f:
            f.write(f"Block {function_name} index {block_idx}: missing 'file' field\n")
        return (block_idx, "error", "missing 'file' field")

    partial_coverage_count = 0
    failed_chain_indices: List[int] = []
    total_indices = block.get("chain_count", 0)

    if total_indices == 0:
        print(f"{proc_id} ⚠️ Block {block.get('function')} has chain_count=0, no valid call chains, skipping")
        return (block_idx, "skipped", "chain_count = 0")

    for current_idx in range(total_indices):
        if getattr(stop_flag, 'value', 0):
            print(f"{proc_id} ℹ️  Global stop flag detected, terminating block loop early.")
            return (block_idx, "stopped", "stop flag during loop")

        chain_dir = os.path.join(main_dir, f"chain{current_idx}")

        if os.path.exists(chain_dir):
            print(f"{proc_id} ℹ️  Subdirectory {chain_dir} already exists, skipping index {current_idx}.")
            continue

        # Only set reference when actually processing this directory to prevent accidental deletion
        current_chain_dir[0] = chain_dir  # Update current chain directory reference
        os.makedirs(chain_dir, exist_ok=True)
        print(f"\n{proc_id} ===== Processing block '{function_name}' - chain {current_idx} (subdir: {chain_dir}) =====")

        print(f"{proc_id} Step 1: Generate fuzz driver...")
        gen_cmd = [sys.executable, "-u", GENERATE_SCRIPT, target_line, json_path, str(current_idx), source_file]
        gen_rc, gen_output = run_command(gen_cmd, cwd=chain_dir)
        print(gen_output)

        driver_file = get_generated_driver(gen_output)

        if gen_rc == 42 or "FATAL_LLM_403" in gen_output:
            try:
                shutil.rmtree(chain_dir, ignore_errors=True)
                current_chain_dir[0] = None
            finally:
                stop_flag.value = 1
                print(f"{proc_id} ❌ Detected LLM 403 forbidden access, cleaned up chain directory and set global stop flag.")
                raise SystemExit(42)

        if driver_file and not os.path.isabs(driver_file):
            driver_file = os.path.join(chain_dir, os.path.basename(driver_file))

        if gen_rc != 0 or not driver_file or not os.path.exists(driver_file):
            print(f"{proc_id} ❌ Error: Driver generation failed for index {current_idx}. Recording error and continuing to next index.")
            failed_chain_indices.append(current_idx)
            with open(ERROR_LIST, "a", encoding="utf-8") as f:
                f.write(f"Block {function_name} index {current_idx}: driver generation failed (file: {source_file})\n")
            try:
                print(f"{proc_id} 🧹 Cleaning up failed chain directory: {chain_dir}")
                shutil.rmtree(chain_dir, ignore_errors=True)
                current_chain_dir[0] = None
            except OSError as e:
                print(f"{proc_id} ⚠️ Failed to clean up directory {chain_dir}: {e}")
            continue 

        dest_driver = os.path.join(chain_dir, os.path.basename(driver_file))
        if os.path.abspath(driver_file) != os.path.abspath(dest_driver):
            shutil.move(driver_file, dest_driver)
            print(f"{proc_id} ✅ Driver moved to: {dest_driver}")
        else:
            print(f"{proc_id} ✅ Driver in place: {dest_driver}")

        compile_sanitize_count = 0
        runtime_sanitize_count = 0
        total_sanitize_count = 0
        run_attempts = 0
        cov_rc = 1

        while True:
            if getattr(stop_flag, 'value', 0):
                print(f"{proc_id} ℹ️  Global stop flag detected, terminating coverage run loop.")
                return (block_idx, "stopped", "stop flag during coverage")

            if run_attempts == 0:
                print(f"{proc_id} Step 2: Run coverage...")
            else:
                print(f"{proc_id} Step 2: Run coverage (sanitize triggered {total_sanitize_count}/{MAX_TOTAL_SANITIZE} times)...")

            run_attempts += 1

            cov_cmd = ["bash", COVERAGE_SCRIPT, chain_dir, dest_driver]
            cov_rc, cov_output = run_command(cov_cmd)
            print(cov_output)

            if cov_rc == 2:
                print(f"{proc_id} ⚠️ Index {current_idx} giving up on driver due to excessive timeout seeds")
                with open(ERROR_LIST, "a", encoding="utf-8") as f:
                    f.write(f"{dest_driver}: Timeout seed count threshold reached, giving up on driver\n")
                try:
                    print(f"{proc_id} 🧹 Cleaning up abandoned chain directory: {chain_dir}")
                    shutil.rmtree(chain_dir, ignore_errors=True)
                    current_chain_dir[0] = None
                except OSError as e:
                    print(f"{proc_id} ⚠️ Failed to clean up directory {chain_dir}: {e}")
                break

            if cov_rc == 0:
                print(f"{proc_id} ✅ Coverage run successful")
                break

            failure_type, sanitize_payload = classify_cov_failure(cov_rc, cov_output)

            if failure_type == "compile":
                failure_label = "Compile"
                if compile_sanitize_count >= MAX_COMPILE_SANITIZE:
                    print(f"{proc_id} ❌ Compile error sanitize limit reached ({MAX_COMPILE_SANITIZE}), giving up on driver")
                    with open(ERROR_LIST, "a", encoding="utf-8") as f:
                        f.write(f"{dest_driver}: Coverage run failed (compile error, sanitized {compile_sanitize_count}/{MAX_COMPILE_SANITIZE} times)\n")
                    break
                if total_sanitize_count >= MAX_TOTAL_SANITIZE:
                    print(f"{proc_id} ❌ Total sanitize limit reached {MAX_TOTAL_SANITIZE}, cannot continue processing compile errors")
                    with open(ERROR_LIST, "a", encoding="utf-8") as f:
                        f.write(f"{dest_driver}: Coverage run failed (exceeded total sanitize limit)\n")
                    break
                compile_sanitize_count += 1
                total_sanitize_count += 1
                print(f"{proc_id} ❌ Compile failed, performing compile sanitize #{compile_sanitize_count}/{MAX_COMPILE_SANITIZE} (total {total_sanitize_count}/{MAX_TOTAL_SANITIZE})...")
            elif failure_type in RUNTIME_SANITIZE_TYPES:
                failure_label = "ASan" if failure_type == "asan" else "UBSan"
                if runtime_sanitize_count >= MAX_RUNTIME_SANITIZE:
                    print(f"{proc_id} ❌ {failure_label} sanitize limit reached ({MAX_RUNTIME_SANITIZE}), giving up on driver")
                    with open(ERROR_LIST, "a", encoding="utf-8") as f:
                        f.write(f"{dest_driver}: Coverage run failed ({failure_label} crash, sanitized {runtime_sanitize_count}/{MAX_RUNTIME_SANITIZE} times)\n")
                    break
                if total_sanitize_count >= MAX_TOTAL_SANITIZE:
                    print(f"{proc_id} ❌ Total sanitize limit reached {MAX_TOTAL_SANITIZE}, cannot continue processing {failure_label} crash")
                    with open(ERROR_LIST, "a", encoding="utf-8") as f:
                        f.write(f"{dest_driver}: Coverage run failed (exceeded total sanitize limit)\n")
                    break
                runtime_sanitize_count += 1
                total_sanitize_count += 1
                print(f"{proc_id} ❌ Dry Run/{failure_label} crash, performing runtime sanitize #{runtime_sanitize_count}/{MAX_RUNTIME_SANITIZE} (total {total_sanitize_count}/{MAX_TOTAL_SANITIZE})...")
            else:
                print(f"{proc_id} ❌ Index {current_idx} Coverage run failed (non-sanitizable error), recording error")
                with open(ERROR_LIST, "a", encoding="utf-8") as f:
                    f.write(f"{dest_driver}: Coverage run failed (non-compile/runtime Sanitizer error)\n")
                break

            sanitize_payload = sanitize_payload or {"type": failure_type, "log": truncate_log(cov_output)}
            sanitize_cmd = [
                sys.executable,
                "-u",
                GENERATE_SCRIPT,
                "--sanitize",
                dest_driver,
                json.dumps(sanitize_payload, ensure_ascii=False)
            ]
            san_rc, san_output = run_command(sanitize_cmd, cwd=chain_dir)
            print(san_output)

            if san_rc != 0:
                print(f"{proc_id} ⚠️ {failure_label} sanitize failed (current {total_sanitize_count}/{MAX_TOTAL_SANITIZE})")
                if ((failure_type == "compile" and compile_sanitize_count >= MAX_COMPILE_SANITIZE) or
                        (failure_type in RUNTIME_SANITIZE_TYPES and runtime_sanitize_count >= MAX_RUNTIME_SANITIZE) or
                        total_sanitize_count >= MAX_TOTAL_SANITIZE):
                    print(f"{proc_id} ❌ Exhausted type or total sanitize limit, giving up on driver")
                    break
            else:
                print(f"{proc_id} ✅ {failure_label} sanitize #{total_sanitize_count}/{MAX_TOTAL_SANITIZE} successful, preparing to re-run coverage...")

        if cov_rc != 0:
            print(f"{proc_id} ⚠️ Index {current_idx} finally failed (coverage attempts {run_attempts} times, sanitized {total_sanitize_count}/{MAX_TOTAL_SANITIZE} times), continuing to next index")
            continue

        if getattr(stop_flag, 'value', 0):
            print(f"{proc_id} ℹ️  Global stop flag detected, skipping coverage check.")
            return (block_idx, "stopped", "stop flag before check")

        print(f"{proc_id} Step 3: Check coverage...")
        lcov_info = os.path.join(chain_dir, "coverage_output", "coverage_total.info")
        if not os.path.exists(lcov_info):
            print(f"{proc_id} ❌ Index {current_idx} no lcov.info file, recording error.")
            with open(ERROR_LIST, "a", encoding="utf-8") as f:
                f.write(f"{dest_driver}: No lcov.info file\n")
            continue

        check_cmd = [sys.executable, "-u", CHECK_SCRIPT, json_path, lcov_info, target_line, source_file]
        check_rc, check_output = run_command(check_cmd)
        print(check_output)
        covered, total = parse_check_result(check_output)

        if total == 0:
            print(f"{proc_id} ❌ Index {current_idx} no lines to check found, recording error.")
            with open(ERROR_LIST, "a", encoding="utf-8") as f:
                f.write(f"{dest_driver}: No lines to check found\n")
            continue

        if covered == total:
            print(f"{proc_id} ✅ Index {current_idx} full coverage! Terminating current block.")
            with open(COVERAGE_LIST, "a", encoding="utf-8") as f:
                f.write(f"{dest_driver}\n")
            current_chain_dir[0] = None  # Don't clean up on success
            # Record block completion
            record_block_progress(PROGRESS_FILE, block_idx, "completed", "full coverage")
            return (block_idx, "ok", "full coverage")
        elif covered > 0:
            partial_coverage_count += 1
            print(f"{proc_id} ℹ️  Index {current_idx} partial coverage (cumulative {partial_coverage_count} times).")
            with open(COVERAGE_LIST, "a", encoding="utf-8") as f:
                f.write(f"{dest_driver}\n")
            current_chain_dir[0] = None  # Don't clean up on success
            if partial_coverage_count >= 3:
                print(f"{proc_id} ✅ Reached 3 partial coverage! Terminating current block.")
                # Record block completion
                record_block_progress(PROGRESS_FILE, block_idx, "completed", ">=3 partial coverage")
                return (block_idx, "ok", ">=3 partial coverage")
        else:
            print(f"{proc_id} ❌ Index {current_idx} target line not covered, recording error.")
            with open(ERROR_LIST, "a", encoding="utf-8") as f:
                f.write(f"{dest_driver}: Target line not covered\n")

    print(f"{proc_id} ℹ️  Block '{function_name}' all indices processed.")
    current_chain_dir[0] = None  # Don't clean up on completion
    if failed_chain_indices:
        message = f"exhausted indices; failed chains {failed_chain_indices}"
        record_block_progress(PROGRESS_FILE, block_idx, "driver_failed", message)
        return (block_idx, "driver_failed", message)
    record_block_progress(PROGRESS_FILE, block_idx, "completed", "exhausted indices")
    return (block_idx, "ok", "exhausted indices")

# ========================= 4. Concurrency & Main =========================

def main(start_block: int = 0, cpu_cores: int = None, max_jobs: int = 4):
    global BASE_DIR, ERROR_LIST, COVERAGE_LIST, PROGRESS_FILE

    sys_cpus = os.cpu_count() or 8

    # Handle cpu_cores parameter
    if cpu_cores is None:
        cpu_cores = max(1, sys_cpus // 2)
        print(f"🧮 --cpu-cores not specified, defaulting to half system: sys={sys_cpus} → using {cpu_cores} cores")
    else:
        if cpu_cores < 1:
            print(f"❌ Error: --cpu-cores={cpu_cores} must be >= 1.", file=sys.stderr)
            sys.exit(1)

    # Handle max_jobs and edge cases
    if cpu_cores < max_jobs:
        print(f"⚠️  cpu_cores({cpu_cores}) < max_jobs({max_jobs}), auto-adjusting max_jobs = {cpu_cores}")
        max_jobs = cpu_cores

    # Calculate parallelism
    parallel_blocks = max(1, cpu_cores // max_jobs)

    print(f"🔧 System configuration:")
    print(f"  - Total system CPU cores: {sys_cpus}")
    print(f"  - Available CPU cores this run: {cpu_cores}")
    print(f"  - Cores per subprocess (MAX_JOBS): {max_jobs}")
    print(f"  - Parallel blocks to process: {parallel_blocks}")

    if parallel_blocks == 1:
        print(f"  ⚠️  Note: Current configuration will process blocks sequentially (one block at a time)")

    print("")

    try:
        config = load_config(Path("config.toml"))
        print("✅ Configuration file loaded successfully.")

        BASE_DIR = config['next_round']['new_driver_base_dir']
        output_dir = config['general']['output_dir']
        json_path_from_config = Path(output_dir) / "get_info_for_LLM.json"

        token_log_path = os.path.join(BASE_DIR, "token_usage.jsonl")
        os.environ["TOKEN_LOG"] = token_log_path
        print(f"  - Token log: {token_log_path}")

        entry_driver_path = config.get('seed_generation', {}).get('entry_driver_path', '')
        driver_lang = detect_driver_language(entry_driver_path)
        os.environ["DRIVER_LANG"] = driver_lang
        print(f"  - Driver language type: {driver_lang.upper()}")

        ERROR_LIST = os.path.join(BASE_DIR, "error_list")
        COVERAGE_LIST = os.path.join(BASE_DIR, "coverage_list")
        PROGRESS_FILE = os.path.join(BASE_DIR, "progress.txt")

        if not json_path_from_config.is_file():
            raise FileNotFoundError(f"Input JSON file not found: {json_path_from_config}")

        print(f"  - Work root directory (BASE_DIR): {BASE_DIR}")
        print(f"  - Input JSON file: {json_path_from_config}")
        print(f"  - Progress file: {PROGRESS_FILE}")

    except (FileNotFoundError, KeyError) as e:
        print(f"\n❌ Error: {e}", file=sys.stderr)
        print("   Please ensure config.toml exists and contains [next_round].new_driver_base_dir and [general].output_dir.", file=sys.stderr)
        sys.exit(1)

    init_directories()

    # Load completed blocks (resume from breakpoint)
    completed_blocks, driver_failed_blocks = load_progress(PROGRESS_FILE)
    if completed_blocks:
        print(f"\n🔄 Detected {len(completed_blocks)} completed blocks, will skip these (resume from breakpoint)")
        print(f"   Completed block indices: {sorted(completed_blocks)}")
    if driver_failed_blocks:
        print(f"⚠️  Detected {len(driver_failed_blocks)} blocks with driver generation failures, will reprocess: {sorted(driver_failed_blocks.keys())}")

    with open(json_path_from_config, "r", encoding="utf-8") as f:
        blocks = json.load(f)

    total_blocks = len(blocks)
    if not (0 <= start_block < total_blocks):
        print(f"⚠️  Invalid start block index {start_block} (total blocks {total_blocks}), starting from block 0.")
        start_block = 0

    manager = Manager()
    stop_flag = manager.Value('i', 0)

    # Filter out completed blocks
    blocks_to_process = []
    skipped_count = 0
    for block_idx in range(start_block, total_blocks):
        if block_idx in completed_blocks:
            skipped_count += 1
            continue
        blocks_to_process.append(
            (blocks[block_idx], str(json_path_from_config), block_idx, stop_flag, max_jobs)
        )

    if skipped_count > 0:
        print(f"📌 Skipping {skipped_count} completed blocks")

    if not blocks_to_process:
        print("\n✅ All blocks completed, nothing to process!")
        return

    print(f"\n===== Starting parallel processing of {len(blocks_to_process)} blocks (parallelism: {parallel_blocks}) =====\n")

    completed_results = []
    try:
        with Pool(processes=parallel_blocks) as pool:
            results = pool.map_async(process_block_wrapper, blocks_to_process, chunksize=1)
            try:
                while True:
                    if results.ready():
                        completed_results = results.get()
                        break
                    if stop_flag.value:
                        print("\n⚠️ Global stop flag detected, terminating all child processes...")
                        pool.terminate()
                        pool.join()
                        completed_results = []
                        break
                    time.sleep(0.2)
            except KeyboardInterrupt:
                print("\n⚠️ Interrupt signal received, terminating all child processes...")
                pool.terminate()
                pool.join()
                print("\n💾 Progress saved to progress file, can continue with same command")
                sys.exit(1)

    except Exception as e:
        print(f"\n❌ Parallel processing error: {e}")

    if completed_results:
        ok = [i for (i, s, _) in completed_results if s == 'ok']
        skipped = [i for (i, s, _) in completed_results if s in ('skipped', 'stopped')]
        err = [i for (i, s, _) in completed_results if s == 'error']
        driver_failed = [i for (i, s, _) in completed_results if s == 'driver_failed']
        print(f"\n✅ Parallel processing complete:")
        print(f"  - Success/normal completion blocks: {ok}")
        print(f"  - Skipped/early stopped blocks: {skipped}")
        print(f"  - Failed blocks: {err}")
        if driver_failed:
            print(f"  - Blocks needing driver completion: {driver_failed}")
    else:
        print("\nℹ️ No completed blocks to report (possibly terminated early or all skipped).")

    print("\n===== All JSON block processing phase ended =====")
    print("Result files:")
    print(f"  - Valid coverage drivers: {COVERAGE_LIST}")
    print(f"  - Error list: {ERROR_LIST}")
    print(f"  - Progress file: {PROGRESS_FILE}")
    
    token_log_path = os.path.join(BASE_DIR, "token_usage.jsonl")
    total_prompt = total_completion = total_total = 0
    llm_call_count = 0  
    retry_count = 0  
    error_count = 0
    sanitize_count = 0 
    
    if os.path.exists(token_log_path):
        try:
            with open(token_log_path, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                        if rec.get("type") == "summary":
                            continue
                        u = rec.get("usage", {})
                        total_prompt += int(u.get("prompt_tokens", 0) or 0)
                        total_completion += int(u.get("completion_tokens", 0) or 0)
                        total_total += int(u.get("total_tokens", u.get("prompt_tokens", 0) + u.get("completion_tokens", 0)) or 0)
                        call_type = rec.get("call_type", "normal")
                        if call_type == "normal":
                            llm_call_count += 1
                        elif call_type == "retry":
                            llm_call_count += 1
                            retry_count += 1
                        elif call_type == "sanitize":
                            llm_call_count += 1
                            sanitize_count += 1
                        elif call_type == "error":
                            error_count += 1
                    except Exception as e:
                        print(f"⚠️ Failed to parse log line: {e}")

            print(f"\n📊 LLM token cost for this execution:")
            print(f"   - prompt_tokens     : {total_prompt:,}")
            print(f"   - completion_tokens : {total_completion:,}")
            print(f"   - total_tokens      : {total_total:,}")
            print(f"\n📈 LLM call statistics:")
            print(f"   - Total calls       : {llm_call_count}")
            print(f"   - Retry count       : {retry_count}")
            print(f"   - Sanitize count    : {sanitize_count}")
            print(f"   - Error count       : {error_count}")
            try:
                with open(token_log_path, "a", encoding="utf-8") as f:
                    summary_rec = {
                        "ts": int(time.time()),
                        "type": "summary",
                        "usage": {
                            "prompt_tokens": total_prompt,
                            "completion_tokens": total_completion,
                            "total_tokens": total_total
                        },
                        "statistics": {
                            "llm_calls": llm_call_count,
                            "retries": retry_count,
                            "sanitizes": sanitize_count,
                            "errors": error_count
                        }
                    }
                    f.write(json.dumps(summary_rec, ensure_ascii=False) + "\n")
            except Exception as e:
                print(f"⚠️ Failed to write token summary record: {e}")
        except Exception as e:
            print(f"⚠️ Failed to count token cost: {e}")
    else:
        print("\nℹ️ No token log found (LLM may not have been called this time or generation script didn't write).")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description='Automated fuzz driver generation + coverage validation tool (supports resume from breakpoint)')
    parser.add_argument('--start-block', type=int, default=0, help='Start block index')
    parser.add_argument('--cpu-cores', type=int, help='Available CPU cores (default: half of system cores)')
    parser.add_argument('--max-jobs', type=int, default=4, help='Cores per subprocess (MAX_JOBS env var, default: 4)')
    args = parser.parse_args()

    main(args.start_block, args.cpu_cores, args.max_jobs)
