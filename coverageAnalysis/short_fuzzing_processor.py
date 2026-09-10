#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
import sys
import re
import datetime
import threading
import traceback
import time
import fcntl
import contextlib
import io
from pathlib import Path
from typing import List, Dict, Set, Tuple, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

# For Python 3.11+
try:
    import tomllib
except ImportError:
    try:
        import toml as tomllib
    except ImportError:
        print("Error: please install the 'toml' package (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

try:
    from fuzzing_compiler import FuzzingCompiler
    from coverage_validator import CoverageValidator
    from checkpoint_manager import CheckpointManager
except ImportError:
    from .fuzzing_compiler import FuzzingCompiler
    from .coverage_validator import CoverageValidator
    from .checkpoint_manager import CheckpointManager

"""
Short fuzzing and coverage evaluation automation script.
Runs short fuzzing on target lines not yet covered in error_list and checks coverage.
"""

__all__ = ["ShortFuzzingProcessor"]

class ShortFuzzingProcessor:
    RAW_LOG_MAX_CHARS = 8000
    VALIDATION_ERROR_TYPES = {
        "afl_compile": "AFL++ compilation failed",
        "afl_fuzzing": "AFL++ fuzzing error",
        "gcov_compile": "gcov compilation failed",
        "gcov_validation": "gcov validation error"
    }

    def __init__(self, config_path: str = "config.toml", checkpoint_path: Optional[str] = None, enable_resume: bool = True):
        self.config_path = config_path
        self.config = self.load_config()
        self.script_dir = Path(__file__).resolve().parent

        # Key paths from config.
        self.base_dir = self.config['next_round']['new_driver_base_dir']
        self.seed_test = self.config['next_round']['seed_test']
        self.output_dir = self.config['general']['output_dir']
        self.json_path = Path(self.output_dir) / "get_info_for_LLM.json"

        # Key file paths.
        self.error_list_file = Path(self.base_dir) / "error_list"
        self.coverage_list_file = Path(self.base_dir) / "coverage_list"

        # Working data.
        self.error_entries = []
        self.covered_dirs = set()
        self.failed_dirs = set()

        # Concurrency control.
        self.stats_lock = Lock()
        self.processed_count = 0
        self.success_count = 0
        self.skipped_count = 0

        # Initialize workspace prefix.
        self.workspace_prefix = self.get_workspace_prefix()

        # Initialize compiler and validator.
        self.compiler = FuzzingCompiler(self.config, self.workspace_prefix)
        self.validator = CoverageValidator(self.config, self.script_dir, self.compiler)

        # Initialize validation log file path.
        self.validation_log_file = Path(self.base_dir) / "validation_errors.log"

        # Initialize checkpoint manager.
        checkpoint_dir = checkpoint_path if checkpoint_path else str(Path(self.output_dir) / ".checkpoints")
        self.checkpoint_manager = CheckpointManager(checkpoint_dir)
        print(f"✅ Checkpoint manager initialized: {checkpoint_dir}")

        self.current_round_domain = "error_chain"

        # Clean up incomplete tasks on startup.
        if enable_resume:
            print("🔄 Cleaning incomplete tasks on startup...")
            self.checkpoint_manager.bootstrap(self.validator.cleanup_fuzzing_artifacts)
            self._enforce_round_restart_policy()
        else:
            print("⚠ Resume disabled; restarting all tasks")

        print("✅ Config loaded")
        print(f"  - Base directory: {self.base_dir}")
        print(f"  - Test seeds dir: {self.seed_test}")
        print(f"  - JSON file: {self.json_path}")
        print(f"  - error_list: {self.error_list_file}")
        print(f"  - coverage_list: {self.coverage_list_file}")
        print(f"  - Resume: {'enabled' if enable_resume else 'disabled'}")

    def _enforce_round_restart_policy(self):
        """Ensure incomplete rounds restart from stage 1."""
        domain, tasks = self._resolve_current_round_tasks()
        self.current_round_domain = domain

        stage_sequence = (
            CheckpointManager.VALIDATION_DRIVER_STAGES
            if domain == "validation_driver"
            else CheckpointManager.ERROR_CHAIN_STAGES
        )

        incomplete_tasks = []
        for task_id, task_info in tasks.items():
            stages = task_info.get("stages", {})
            if not stages:
                incomplete_tasks.append(task_id)
                continue

            all_completed = True
            for stage in stage_sequence:
                stage_status = stages.get(stage, {})
                if stage_status.get("status") != "completed":
                    all_completed = False
                    break

            if not all_completed:
                incomplete_tasks.append(task_id)

        if not incomplete_tasks:
            round_label = "validation" if domain == "validation_driver" else "coverage"
            print(f"ℹ️ Current round: {round_label} (all tasks completed or not started)")
            return

        round_label = "validation" if domain == "validation_driver" else "coverage"
        print(f"⚠ Detected {len(incomplete_tasks)} incomplete {round_label} tasks; restarting from stage 1")

        for task_id in incomplete_tasks:
            self._reset_round_task(domain, task_id)

    def _resolve_current_round_tasks(self) -> Tuple[str, Dict]:
        """Determine current round based on checkpoint state."""
        base_dir_path = Path(self.base_dir).expanduser()
        path_discoveries_log = base_dir_path / "path_discoveries.log"

        validation_tasks = self.checkpoint_manager.get_all_tasks("validation_driver")
        if validation_tasks or path_discoveries_log.exists():
            if validation_tasks:
                print("ℹ️ Validation round state detected; prioritizing validation round")
            else:
                print("ℹ️ Detected path_discoveries.log; treating as validation round")
            return "validation_driver", validation_tasks

        error_tasks = self.checkpoint_manager.get_all_tasks("error_chain")
        if error_tasks:
            print("ℹ️ Currently in coverage validation round")
        else:
            print("ℹ️ No tasks recorded for coverage round; starting fresh")
        return "error_chain", error_tasks

    def _reset_round_task(self, domain: str, task_id: str):
        """Reset a task to ensure it restarts from stage 1."""
        target_path = Path(task_id) if domain == "error_chain" else Path(task_id).parent
        round_label = "validation" if domain == "validation_driver" else "coverage"

        print(f"   ↩️ Resetting {round_label} task: {task_id}")

        try:
            self.validator.cleanup_fuzzing_artifacts(str(target_path))
        except Exception as exc:
            print(f"   ⚠ Warning while cleaning task: {exc}")

        self.checkpoint_manager.reset_task(task_id)

    def load_config(self) -> dict:
        """Load TOML config file."""
        if not Path(self.config_path).is_file():
            raise FileNotFoundError(f"Config file not found: {self.config_path}")
        with open(self.config_path, "rb") as f:
            return tomllib.load(f)

    def get_workspace_prefix(self) -> str:
        """Get workspace prefix."""
        config = self.config
        next_round = config.get("next_round", {})
        seed_test = next_round.get("seed_test", "")
        seed_path = next_round.get("seed_path", "")

        # Check if seed_test exists and has content.
        if seed_test and Path(seed_test).exists():
            try:
                if any(Path(seed_test).iterdir()):
                    seed_dir = seed_test
                else:
                    seed_dir = seed_path
            except:
                seed_dir = seed_path
        else:
            seed_dir = seed_path

        if not seed_dir:
            print("❌ No valid seed path found")
            return "/root/cov_fuzz"

        match = re.match(r'^(.*?)(?=/database)', seed_dir)
        if match:
            workspace_prefix = match.group(1)
            print(f"i Workspace prefix: {workspace_prefix}")
            return workspace_prefix
        else:
            print("⚠ Warning: unable to extract workspace prefix from seed_path; using /root/cov_fuzz")
            return "/root/cov_fuzz"

    def parse_error_list(self) -> List[Dict]:
        """Parse error_list to extract entries with uncovered target lines."""
        if not self.error_list_file.exists():
            print(f"❌ error_list file not found: {self.error_list_file}")
            return []

        error_entries = []
        uncovered_pattern = re.compile(r'^(.+?/([^/]+_\d+))/chain(\d+)/driver_.+?: Target line not covered$')

        with open(self.error_list_file, "r", encoding="utf-8") as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line or "Target line not covered" not in line:
                    continue

                match = uncovered_pattern.match(line)
                if match:
                    function_block_path = match.group(1)
                    function_block = match.group(2)
                    chain_idx = match.group(3)

                    error_entries.append({
                        'full_path': function_block_path,
                        'function_block': function_block,
                        'chain_idx': int(chain_idx),
                        'line_content': line,
                        'line_number': line_num
                    })

        print(f"✅ Parsed {len(error_entries)} entries with uncovered target lines from error_list")
        return error_entries

    def load_coverage_list(self) -> Set[str]:
        """Load covered directories from coverage_list."""
        covered_dirs = set()

        if not self.coverage_list_file.exists():
            print(f"i coverage_list file not found; will create: {self.coverage_list_file}")
            return covered_dirs

        with open(self.coverage_list_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    driver_path = Path(line)
                    function_block_path = driver_path.parent.parent
                    covered_dirs.add(str(function_block_path))

        print(f"✅ Loaded {len(covered_dirs)} covered directories from coverage_list")
        return covered_dirs

    def get_target_line_info(self, function_block: str) -> Optional[Dict]:
        """Get target line info from get_info_for_LLM.json."""
        if not self.json_path.exists():
            print(f"❌ JSON file not found: {self.json_path}")
            return None

        try:
            with open(self.json_path, "r", encoding="utf-8") as f:
                blocks = json.load(f)

            parts = function_block.split('_')
            if len(parts) < 2:
                return None

            function_name = '_'.join(parts[:-1])
            block_idx = int(parts[-1])

            for i, block in enumerate(blocks):
                if (block.get("function") == function_name and i == block_idx):
                    uncovered_lines = block.get("uncovered_lines", [])
                    if uncovered_lines:
                        first_line = uncovered_lines[0].split("-")[0]
                        return {
                            'function': function_name,
                            'block_idx': block_idx,
                            'target_line': int(first_line),
                            'source_file': block.get("file", ""),
                            'all_uncovered_lines': uncovered_lines
                        }
        except Exception as e:
            print(f"❌ Failed to parse JSON file: {e}")

        return None

    def log_validation_error(self, driver_path: str, validation_type: str, error_info: str,
                             exception: Exception = None, raw_logs: Optional[str] = None):
        """Log key validation errors to file (limited to four configured types).

        Args:
            driver_path: Driver path or related directory.
            validation_type: Validation type ('afl_compile', 'afl_fuzzing', 'gcov_compile', 'gcov_validation').
            error_info: Error description.
            exception: Exception object (if any).
            raw_logs: Raw console output (optional).
        """
        if validation_type not in self.VALIDATION_ERROR_TYPES:
            print(f"ℹ️ Ignoring unconfigured validation error type: {validation_type} - {driver_path}")
            return

        try:
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            log_entry = f"\n{'='*80}\n"
            log_entry += f"[{timestamp}] Validation error record\n"
            log_entry += f"Driver path: {driver_path}\n"
            log_entry += f"Validation type: {self.VALIDATION_ERROR_TYPES[validation_type]} ({validation_type})\n"
            log_entry += f"Error description: {error_info}\n"

            if raw_logs:
                raw_logs = raw_logs.rstrip()
                trimmed = False
                if len(raw_logs) > self.RAW_LOG_MAX_CHARS:
                    raw_logs = raw_logs[-self.RAW_LOG_MAX_CHARS:]
                    trimmed = True
                log_entry += "Raw error output:\n"
                log_entry += f"{raw_logs}\n"
                if trimmed:
                    log_entry += f"...(kept last {self.RAW_LOG_MAX_CHARS} chars only)\n"

            if exception:
                log_entry += f"Exception type: {type(exception).__name__}\n"
                log_entry += f"Exception message: {str(exception)}\n"
                log_entry += f"Stack trace:\n{traceback.format_exc()}\n"

            log_entry += f"{'='*80}\n"

            with open(self.validation_log_file, "a", encoding="utf-8") as f:
                f.write(log_entry)

            print(f"📝 Logged validation error: {validation_type} - {driver_path}")

        except Exception as e:
            print(f"⚠ Error while logging validation error: {e}")

    def log_successful_coverage(self, chain_dir: str, target_info: Dict, coverage_result: str):
        """Log successfully covered entries to a log file."""
        try:
            log_file = Path(self.base_dir) / "successful_coverage.log"

            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            target_line = target_info.get('target_line')
            source_file = target_info.get('source_file') or "Unknown file"
            function_block = target_info.get('function', '')
            coverage_desc = coverage_result or "Covered"
            target_line_desc = str(target_line) if target_line is not None else "Unknown line"

            with open(log_file, "a", encoding="utf-8") as f:
                f.write(f"[{timestamp}] {coverage_desc}: {chain_dir}\n")
                f.write(f"    Target: {target_line_desc} in {source_file}\n")
                if function_block:
                    f.write(f"    Function: {function_block}\n")
                else:
                    f.write("    Function: Unknown\n")
                f.write("-" * 80 + "\n")

            print(f"📝 Logged successful coverage: {log_file}")

        except Exception as e:
            print(f"⚠ Error while logging successful coverage: {e}")

    def update_error_and_coverage_lists(self, chain_dir: str, is_covered: bool, driver_path: str):
        """Update error_list and coverage_list."""
        if is_covered:
            self.remove_from_error_list(chain_dir)
            self.add_to_coverage_list(driver_path)

    def remove_from_error_list(self, chain_dir: str):
        """Remove the entry for a directory from error_list."""
        if not self.error_list_file.exists():
            return

        try:
            with open(self.error_list_file, "r", encoding="utf-8") as f:
                lines = f.readlines()

            updated_lines = []
            removed_count = 0

            for line in lines:
                if chain_dir in line and "Target line not covered" in line:
                    removed_count += 1
                else:
                    updated_lines.append(line)

            if removed_count > 0:
                with open(self.error_list_file, "w", encoding="utf-8") as f:
                    f.writelines(updated_lines)
                print(f"✅ Removed {removed_count} entries from error_list: {chain_dir}")

        except Exception as e:
            print(f"❌ Failed to update error_list: {e}")

    def add_to_coverage_list(self, driver_path: str):
        """Add driver path to coverage_list and update covered_dirs.

        ✅ Fix 3: use file locking to avoid concurrent write races.
        """
        try:
            # Use file lock to ensure safe concurrent writes.
            with open(self.coverage_list_file, "a", encoding="utf-8") as f:
                # Acquire exclusive lock.
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                try:
                    f.write(driver_path + "\n")
                    f.flush()  # Ensure immediate flush to disk.
                finally:
                    # Release lock.
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)

            print(f"✅ Added to coverage_list: {driver_path}")

            # Keep covered_dirs in sync.
            driver_path_obj = Path(driver_path)
            function_block_path = driver_path_obj.parent.parent
            with self.stats_lock:
                self.covered_dirs.add(str(function_block_path))

        except Exception as e:
            print(f"❌ Failed to update coverage_list: {e}")

    def process_single_chain(self, error_entry: Dict, thread_id: int = 0):
        """Process a single chain directory."""
        function_block_path = error_entry['full_path']
        function_block = error_entry['function_block']

        print(f"\n{'='*60}")
        print(f"🔄 Processing directory: {function_block_path}")
        print(f"   Function block: {function_block}")
        print(f"   Chain index: {error_entry['chain_idx']}")

        if function_block_path in self.covered_dirs:
            print(f"⏭  Skipped (already in coverage_list): {function_block_path}")
            return "skipped"

        target_info = self.get_target_line_info(function_block)
        if not target_info:
            print(f"❌ Failed to get target line info: {function_block}")
            return False

        print(f"   Target line: {target_info['target_line']}")
        print(f"   Source file: {target_info['source_file']}")

        source_file_path = error_entry['line_content'].replace(': Target line not covered', '')
        chain_dir = str(Path(source_file_path).parent)

        # Check checkpoint state.
        domain, next_stage, stage_index = self.checkpoint_manager.next_stage(chain_dir)

        if next_stage is None:
            print(f"⏭  Skipped (all stages completed): {function_block_path}")
            return "completed"

        print(f"   Starting stage: {next_stage} ({stage_index + 1}/5)")

        try:
            # Step 1: afl_compile_primary stage.
            if stage_index <= 0:
                self.checkpoint_manager.begin_stage(chain_dir, "afl_compile_primary", {
                    "driver": source_file_path
                })

                try:
                    # Compile stage.
                    print("🔨 Stage 1/5: AFL++ compilation")
                    fuzz_rc, fuzz_output = self.run_aflpp_fuzzing_for_source(chain_dir, source_file_path, timeout_sec=300)

                    if fuzz_rc != 0:
                        self.checkpoint_manager.fail_stage(chain_dir, "afl_compile_primary", f"AFL++ compilation failed: {fuzz_output}")
                        print(f"❌ AFL++ fuzzing failed: {chain_dir} - {fuzz_output}")
                        return False

                    self.checkpoint_manager.complete_stage(chain_dir, "afl_compile_primary")
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(chain_dir, "afl_compile_primary", "Interrupted by user", {
                        "driver": source_file_path
                    })
                    self.validator.cleanup_fuzzing_artifacts(chain_dir)
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(chain_dir, "afl_compile_primary", str(e))
                    print(f"❌ Compilation stage error: {chain_dir} - {e}")
                    return False

            # Step 2: afl_fuzz_primary stage.
            if stage_index <= 1:
                self.checkpoint_manager.begin_stage(chain_dir, "afl_fuzz_primary")

                try:
                    print("🚀 Stage 2/5: AFL++ fuzzing")
                    # Fuzzing is done in run_aflpp_fuzzing_for_source.

                    # Record runtime info.
                    paths_found = self.validator.parse_fuzzer_stats(chain_dir)
                    ctx = {}
                    if paths_found is not None and paths_found > 0:
                        ctx["paths_found"] = paths_found

                    self.checkpoint_manager.complete_stage(chain_dir, "afl_fuzz_primary", ctx)
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(chain_dir, "afl_fuzz_primary", "Interrupted by user")
                    self.validator.cleanup_fuzzing_artifacts(chain_dir)
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(chain_dir, "afl_fuzz_primary", str(e))
                    print(f"❌ Fuzzing stage error: {chain_dir} - {e}")
                    return False

            # Step 3: coverage_collect stage.
            if stage_index <= 2:
                self.checkpoint_manager.begin_stage(chain_dir, "coverage_collect")

                try:
                    print("📊 Stage 3/5: Coverage analysis")
                    cov_rc, cov_output = self.validator.run_coverage_analysis(chain_dir)

                    if cov_rc != 0:
                        self.checkpoint_manager.fail_stage(chain_dir, "coverage_collect", f"Coverage analysis failed: {cov_output}")
                        print(f"❌ Coverage analysis failed: {chain_dir}")
                        return False

                    # Record coverage file path.
                    chain_path = Path(chain_dir)
                    coverage_info = chain_path / "coverage_output" / "coverage_total.info"
                    self.checkpoint_manager.complete_stage(chain_dir, "coverage_collect", {
                        "info_file": str(coverage_info)
                    })
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(chain_dir, "coverage_collect", "Interrupted by user")
                    self.validator.cleanup_fuzzing_artifacts(chain_dir)
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(chain_dir, "coverage_collect", str(e))
                    print(f"❌ Coverage analysis stage error: {chain_dir} - {e}")
                    return False

            # Step 4: line_check stage.
            if stage_index <= 3:
                self.checkpoint_manager.begin_stage(chain_dir, "line_check")

                try:
                    print("🔍 Stage 4/5: Check target line coverage")
                    is_covered, coverage_result = self.validator.check_line_coverage(chain_dir, target_info)

                    # Record path discovery.
                    paths_found = self.validator.parse_fuzzer_stats(chain_dir)
                    if paths_found is not None and paths_found > 0:
                        with self.validator.path_discoveries_lock:
                            self.validator.path_discoveries[chain_dir] = paths_found
                        print(f"📊 Recorded path discovery: {chain_dir} -> {paths_found} paths")

                    self.checkpoint_manager.complete_stage(chain_dir, "line_check", {
                        "covered": is_covered,
                        "result": coverage_result
                    })
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(chain_dir, "line_check", "Interrupted by user")
                    self.validator.cleanup_fuzzing_artifacts(chain_dir)
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(chain_dir, "line_check", str(e))
                    print(f"❌ Target line check stage error: {chain_dir} - {e}")
                    return False

            # Step 5: post_update stage.
            if stage_index <= 4:
                self.checkpoint_manager.begin_stage(chain_dir, "post_update")

                try:
                    print("📝 Stage 5/5: Update lists")
                    # Get line_check stage result.
                    line_check_status = self.checkpoint_manager.get_stage_status(chain_dir, "line_check")
                    is_covered = line_check_status.get("ctx", {}).get("covered", False) if line_check_status else False

                    if is_covered:
                        self.update_error_and_coverage_lists(chain_dir, True, source_file_path)
                        coverage_result = line_check_status.get("ctx", {}).get("result", "Covered")
                        self.log_successful_coverage(chain_dir, target_info, coverage_result)
                        print(f"🎉 Success! Target line is {coverage_result}: {chain_dir}")
                    else:
                        print(f"❌ Processing complete but target line not covered: {chain_dir}")

                    self.checkpoint_manager.complete_stage(chain_dir, "post_update")
                    return is_covered
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(chain_dir, "post_update", "Interrupted by user")
                    self.validator.cleanup_fuzzing_artifacts(chain_dir)
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(chain_dir, "post_update", str(e))
                    print(f"❌ Update stage error: {chain_dir} - {e}")
                    return False

        except KeyboardInterrupt:
            print(f"\n⚠ Processing interrupted by user: {chain_dir}")
            raise
        except Exception as e:
            print(f"❌ Processing error: {chain_dir} - {e}")
            return False

    def run_aflpp_fuzzing_for_source(self, chain_dir: str, source_file_path: str, timeout_sec: int = 300) -> Tuple[int, str]:
        """Run AFL++ fuzzing for a specific source file."""
        chain_path = Path(chain_dir)
        source_path = Path(source_file_path)

        if not source_path.exists():
            return 1, f"Source file not found: {source_file_path}"

        print(f"🚀 Starting short AFL++ fuzzing ({timeout_sec}s): {chain_dir}")
        print(f"   Source file: {source_file_path}")

        # Step 1: compile with AFL++.
        compile_rc, compile_result = self.compiler.compile_aflpp_driver(source_file_path, chain_dir)
        if compile_rc != 0:
            return compile_rc, f"AFL++ compilation failed: {compile_result}"

        # Step 2: run AFL++ fuzzing.
        driver_bin = compile_result
        return self.validator.run_aflpp_fuzzing(chain_dir, driver_bin, timeout_sec)

    def run(self, max_processes: int = 1):
        """Run the main processing workflow."""
        print(f"\n{'='*80}")
        print("🚀 Starting short fuzzing and coverage evaluation workflow")
        print(f"{'='*80}")

        if self.current_round_domain == "validation_driver":
            print("ℹ️ Currently in validation round; skipping coverage validation")
            self.covered_dirs = self.load_coverage_list()
            self.validate_drivers(max_processes=1)
            return

        self.error_entries = self.parse_error_list()
        if not self.error_entries:
            print("✅ No entries with uncovered target lines; workflow complete")
            return

        self.covered_dirs = self.load_coverage_list()

        total_entries = len(self.error_entries)

        print(f"\n📋 Total entries to process: {total_entries}")
        print(f"🔧 Parallel mode: {max_processes} threads")

        if max_processes == 1:
            print("📝 Using sequential mode")
            self._run_sequential()
        else:
            print("📝 Using parallel mode (1 thread per entry)")
            self._run_parallel(max_processes)

    def _run_sequential(self):
        """Sequential processing mode."""
        total_entries = len(self.error_entries)

        for i, error_entry in enumerate(self.error_entries, 1):
            print(f"\n📊 Progress: {i}/{total_entries}")

            try:
                result = self.process_single_chain(error_entry, thread_id=0)

                with self.stats_lock:
                    self.processed_count += 1
                    if result == "skipped":
                        self.skipped_count += 1
                    elif result:
                        self.success_count += 1

                if i % 5 == 0 or i == total_entries:
                    self._print_progress(total_entries)

            except KeyboardInterrupt:
                print(f"\n⚠ Processing interrupted by user (processed {i-1}/{total_entries})")
                break
            except Exception as e:
                print(f"❌ Error while processing entry: {e}")
                with self.stats_lock:
                    self.processed_count += 1
                continue

        self._print_final_results()
        self.process_path_discoveries()
        self.validate_drivers(max_processes=1)

    def _run_parallel(self, max_processes: int):
        """Parallel processing mode.

        ✅ Fix 1: improve KeyboardInterrupt handling to ensure proper cleanup.
        """
        total_entries = len(self.error_entries)

        stop_progress_monitor = threading.Event()
        progress_thread = threading.Thread(
            target=self._progress_monitor,
            args=(total_entries, stop_progress_monitor),
            daemon=True
        )
        progress_thread.start()

        executor = ThreadPoolExecutor(max_workers=max_processes)
        future_to_entry = {}
        interrupted = False

        try:
            # Submit all tasks.
            future_to_entry = {
                executor.submit(self._process_single_chain_wrapper, entry, idx): (entry, idx)
                for idx, entry in enumerate(self.error_entries)
            }

            # Handle completed tasks.
            for future in as_completed(future_to_entry):
                entry, idx = future_to_entry[future]

                try:
                    result = future.result()
                except Exception as e:
                    print(f"❌ Thread processing error: {entry['full_path']} - {e}")
                    with self.stats_lock:
                        self.processed_count += 1

        except KeyboardInterrupt:
            print("\n⚠ Processing interrupted by user, cleaning up...")
            interrupted = True

            # Cancel all unfinished tasks.
            for future in future_to_entry.keys():
                if not future.done():
                    future.cancel()

            # Wait for started tasks to finish (max 5 seconds).
            print("   Waiting for running tasks to finish...")
            executor.shutdown(wait=True, cancel_futures=True)

        finally:
            # Ensure progress monitor thread stops.
            stop_progress_monitor.set()
            progress_thread.join(timeout=2)

            # Continue only on normal exit.
            if not interrupted:
                executor.shutdown(wait=True)
                self._print_final_results()
                self.process_path_discoveries()
                self.validate_drivers(max_processes=1)
            else:
                print("⚠ Skipping follow-up work due to interruption")
                raise  # Re-raise to terminate.

    def _process_single_chain_wrapper(self, error_entry: Dict, entry_idx: int):
        """Wrapper for parallel processing."""
        thread_id = threading.current_thread().ident % 10000

        try:
            result = self.process_single_chain(error_entry, thread_id)

            with self.stats_lock:
                self.processed_count += 1
                if result == "skipped":
                    self.skipped_count += 1
                elif result:
                    self.success_count += 1

            return result
        except Exception as e:
            print(f"❌ [Thread {thread_id}] Wrapper error: {error_entry['full_path']} - {e}")
            with self.stats_lock:
                self.processed_count += 1
            return False

    def _progress_monitor(self, total_entries: int, stop_event: threading.Event):
        """Progress monitor thread."""
        import time
        while not stop_event.is_set():
            time.sleep(5)
            if not stop_event.is_set():
                self._print_progress(total_entries, show_timestamp=True)

    def _print_progress(self, total_entries: int, show_timestamp: bool = False):
        """Print current progress."""
        import time
        with self.stats_lock:
            processed = self.processed_count
            success = self.success_count
            skipped = self.skipped_count

        timestamp = f"[{time.strftime('%H:%M:%S')}] " if show_timestamp else ""

        print(f"\n{timestamp}📈 Current stats:")
        print(f"   - Total entries: {total_entries}")
        print(f"   - Processed: {processed}")
        print(f"   - Covered successfully: {success}")
        print(f"   - Skipped: {skipped}")
        print(f"   - Success rate: {(success/processed*100):.1f}%" if processed > 0 else "")
        print(f"   - Completion rate: {(processed/total_entries*100):.1f}%")

    def process_path_discoveries(self):
        """Process path discoveries: sort by path count and add top 15% to coverage_list.
        
        Note: filter out entries whose target lines are already covered to avoid duplicates.
        """
        with self.validator.path_discoveries_lock:
            discoveries = dict(self.validator.path_discoveries)

        if not discoveries:
            print("\nℹ️ No path discovery entries found")
            return

        print(f"\n{'='*80}")
        print("📋 Processing path discoveries")
        print(f"{'='*80}")
        print(f"   Entries with paths: {len(discoveries)}")

        # Filter out entries already in covered_dirs (target line already covered).
        filtered_discoveries = {}
        filtered_count = 0
        
        with self.stats_lock:
            current_covered_dirs = set(self.covered_dirs)
        
        for chain_dir, paths in discoveries.items():
            # Extract function_block_path from chain_dir.
            # chain_dir format: /path/to/function_block_N/chainM
            chain_path = Path(chain_dir)
            function_block_path = str(chain_path.parent)
            
            if function_block_path not in current_covered_dirs:
                filtered_discoveries[chain_dir] = paths
            else:
                filtered_count += 1
        
        print(f"   Filtered already covered entries: {filtered_count}")
        print(f"   Entries to process: {len(filtered_discoveries)}")
        
        if not filtered_discoveries:
            print("ℹ️ All discovered entries are already covered; nothing to do")
            return

        sorted_discoveries = sorted(filtered_discoveries.items(), key=lambda x: x[1], reverse=True)

        cpu_count = os.cpu_count() or 1
        top_15_percent_count = max(1, int(len(sorted_discoveries) * 0.15))
        top_15_percent_count = min(top_15_percent_count, cpu_count)
        top_entries = sorted_discoveries[:top_15_percent_count]

        print(f"   Top 15% entry count: {top_15_percent_count} (CPU cap: {cpu_count})")
        print("\n🏆 Top 15% by path count:")

        log_file = Path(self.base_dir) / "path_discoveries.log"
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with open(log_file, "a", encoding="utf-8") as log:
            log.write(f"\n{'='*80}\n")
            log.write(f"[{timestamp}] Path discovery processing (top 15%, CPU cap: {cpu_count})\n")
            log.write(f"{'='*80}\n")
            log.write(f"Total entries: {len(discoveries)}\n")
            log.write(f"Filtered (already covered): {filtered_count}\n")
            log.write(f"Entries to process: {len(filtered_discoveries)}\n")
            log.write(f"Selected entries: {top_15_percent_count}\n\n")

            for i, (chain_dir, paths) in enumerate(top_entries, 1):
                print(f"   {i}. {chain_dir} -> {paths} paths")

                chain_path = Path(chain_dir)
                driver_candidates = list(chain_path.glob("driver_*.c")) + list(chain_path.glob("driver_*.cpp"))

                if driver_candidates:
                    driver_path = str(driver_candidates[0])
                    self.add_to_coverage_list(driver_path)
                    self.remove_from_error_list(chain_dir)
                    print(f"      ✅ Added to coverage_list: {driver_path}")
                    log.write(f"{i}. [{paths} paths] {driver_path}\n")
                else:
                    print(f"      ⚠️ Driver file not found: {chain_dir}")
                    log.write(f"{i}. [{paths} paths] {chain_dir} (driver not found)\n")

        print(f"\n✅ Path discovery processing complete: {top_15_percent_count}/{len(filtered_discoveries)} entries added to coverage_list")

    def validate_drivers(self, max_processes: int = 1):
        """Validate all drivers in coverage_list."""
        print(f"\n{'='*80}")
        print("🔍 Driver validation")
        print(f"{'='*80}")

        if not self.coverage_list_file.exists():
            print("ℹ️ coverage_list file not found; skipping validation")
            return

        with open(self.coverage_list_file, "r", encoding="utf-8") as f:
            driver_paths = [line.strip() for line in f if line.strip()]

        if not driver_paths:
            print("ℹ️ coverage_list is empty; skipping validation")
            return

        print(f"   Drivers to validate: {len(driver_paths)}")
        print("   Parallel mode: forced sequential")
        print(f"   Validation log: {self.validation_log_file}")

        validation_results = {}  # {driver_path: (afl_ok, gcov_ok, gcda_ok)}

        # Forced sequential validation.
        for i, driver_path in enumerate(driver_paths, 1):
            try:
                print(f"\n🔍 [{i}/{len(driver_paths)}] Starting driver validation: {driver_path}")

                # Check checkpoint state.
                domain, next_stage, stage_index = self.checkpoint_manager.next_stage(driver_path)

                if next_stage is None:
                    print(f"⏭  Skipped (all stages completed): {driver_path}")
                    # Attempt to reuse previous validation results.
                    continue

                print(f"   Starting stage: {next_stage} ({stage_index + 1}/5)")

                try:
                    result = self.validate_single_driver_with_checkpoint(driver_path, i, len(driver_paths), stage_index)
                    if result:
                        validation_results[driver_path] = result
                        print(f"✅ Driver validation completed: {driver_path} - {result}")
                    else:
                        print(f"❌ Driver validation failed: {driver_path}")
                except KeyboardInterrupt:
                    print(f"\n⚠ Driver validation interrupted by user: {driver_path}")
                    self.checkpoint_manager.fail_stage(driver_path, next_stage, "Interrupted by user")
                    self.validator.cleanup_fuzzing_artifacts(Path(driver_path).parent)
                    raise
            except Exception as e:
                print(f"❌ Error validating driver: {driver_path} - {e}")
                continue

        self._update_coverage_list_with_errors(validation_results)
        self._print_validation_summary(validation_results)

    def validate_single_driver_with_checkpoint(self, driver_path: str, index: int, total: int, stage_index: int) -> Optional[Tuple[bool, bool, bool]]:
        """Validate a single driver with checkpoint integration.

        Args:
            driver_path: Driver file path.
            index: Current index.
            total: Total count.
            stage_index: Starting stage index.

        Returns:
            (afl_ok, gcov_ok, gcda_ok) or None
        """
        source_path = Path(driver_path)
        if not source_path.exists():
            error_info = f"Source file not found: {driver_path}"
            print(f"   ⚠️ {error_info}, skipping")
            return (False, False, False)

        chain_dir = source_path.parent
        afl_compile_ok = False
        gcov_ok = False
        afl_ok = False
        gcda_ok = False

        # Restore completed stage booleans from checkpoint.
        # These variables are critical when resuming.
        if stage_index > 0:
            # Check afl_compile_validation stage.
            afl_compile_status = self.checkpoint_manager.get_stage_status(driver_path, "afl_compile_validation")
            if afl_compile_status and afl_compile_status.get("status") == "completed":
                afl_compile_ok = True
                print("   📋 Restored from checkpoint: AFL++ compile completed")

        if stage_index > 1:
            # Check gcov_compile_validation stage.
            gcov_compile_status = self.checkpoint_manager.get_stage_status(driver_path, "gcov_compile_validation")
            if gcov_compile_status and gcov_compile_status.get("status") == "completed":
                gcov_ok = True
                print("   📋 Restored from checkpoint: gcov compile completed")

        if stage_index > 2:
            # Check afl_fuzz_validation stage.
            afl_fuzz_status = self.checkpoint_manager.get_stage_status(driver_path, "afl_fuzz_validation")
            if afl_fuzz_status and afl_fuzz_status.get("status") == "completed":
                # Prefer ctx values for afl_ok/gcda_ok; fall back to duration check.
                ctx = afl_fuzz_status.get("ctx", {})
                saved_afl_ok = ctx.get("afl_ok")
                saved_gcda_ok = ctx.get("gcda_ok")

                if saved_afl_ok is not None:
                    afl_ok = saved_afl_ok
                    elapsed = ctx.get("elapsed", 0)
                    if afl_ok:
                        print(f"   📋 Restored from checkpoint: AFL++ fuzzing completed ({elapsed:.1f}s)")
                    else:
                        print(f"   📋 Restored from checkpoint: AFL++ fuzzing failed ({elapsed:.1f}s)")
                else:
                    # ✅ Fix 2: use CoverageValidator unified threshold constant.
                    elapsed = ctx.get("elapsed", 0)
                    afl_ok = elapsed >= CoverageValidator.AFL_FUZZ_TIME_THRESHOLD
                    if afl_ok:
                        print(f"   📋 Restored from checkpoint: AFL++ fuzzing completed ({elapsed:.1f}s)")
                    else:
                        print(f"   📋 Restored from checkpoint: AFL++ fuzzing failed ({elapsed:.1f}s < {CoverageValidator.AFL_FUZZ_TIME_THRESHOLD}s)")

                if saved_gcda_ok is not None:
                    gcda_ok = saved_gcda_ok
                    if gcda_ok:
                        print("   📋 Restored from checkpoint: gcda files generated")
                    else:
                        print("   📋 Restored from checkpoint: gcda files not generated")
                else:
                    # Fallback: get gcda status from gcov_replay stage.
                    gcov_replay_status = self.checkpoint_manager.get_stage_status(driver_path, "gcov_replay")
                    if gcov_replay_status and gcov_replay_status.get("status") == "completed":
                        ctx_replay = gcov_replay_status.get("ctx", {})
                        gcda_count = ctx_replay.get("gcda_files", 0)
                        gcda_ok = gcda_count > 0
                        print(f"   📋 Restored from checkpoint: gcda file check ({gcda_count} files)")
            else:
                # If afl_compile_ok and gcov_ok completed but afl_fuzz_validation not,
                # check gcov_replay to get gcda status.
                gcov_replay_status = self.checkpoint_manager.get_stage_status(driver_path, "gcov_replay")
                if gcov_replay_status and gcov_replay_status.get("status") == "completed":
                    ctx = gcov_replay_status.get("ctx", {})
                    gcda_count = ctx.get("gcda_files", 0)
                    gcda_ok = gcda_count > 0

        if stage_index > 3:
            # Check gcov_replay stage.
            gcov_replay_status = self.checkpoint_manager.get_stage_status(driver_path, "gcov_replay")
            if gcov_replay_status and gcov_replay_status.get("status") == "completed":
                ctx = gcov_replay_status.get("ctx", {})
                gcda_count = ctx.get("gcda_files", 0)
                gcda_ok = gcda_count > 0
                print(f"   📋 Restored from checkpoint: gcov validation completed (gcda files: {gcda_count})")

        fuzz_logs = ""
        try:
            # Step 1: afl_compile_validation stage.
            if stage_index <= 0:
                self.checkpoint_manager.begin_stage(driver_path, "afl_compile_validation")

                try:
                    print("   🔨 Stage 1/5: AFL++ compile validation...")
                    afl_compile_ok = self._validate_afl_compile_with_logging(str(source_path), str(chain_dir))
                    print(f"      {'✅' if afl_compile_ok else '❌'} AFL++ compile {'succeeded' if afl_compile_ok else 'failed'}")
                    self.checkpoint_manager.complete_stage(driver_path, "afl_compile_validation")
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(driver_path, "afl_compile_validation", "Interrupted by user")
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(driver_path, "afl_compile_validation", str(e))
                    print(f"      ❌ AFL++ compile validation error: {e}")
                    self.log_validation_error(
                        driver_path=str(source_path),
                        validation_type="afl_compile",
                        error_info=f"AFL++ compile validation error: {e}",
                        exception=e
                    )
                    afl_compile_ok = False

            # Step 2: gcov_compile_validation stage.
            if stage_index <= 1 and afl_compile_ok:
                self.checkpoint_manager.begin_stage(driver_path, "gcov_compile_validation")

                try:
                    print("   🔨 Stage 2/5: gcov compile validation...")
                    gcov_ok = self._validate_gcov_compile_with_logging(str(source_path), str(chain_dir))
                    print(f"      {'✅' if gcov_ok else '❌'} gcov compile {'succeeded' if gcov_ok else 'failed'}")
                    self.checkpoint_manager.complete_stage(driver_path, "gcov_compile_validation")
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(driver_path, "gcov_compile_validation", "Interrupted by user")
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(driver_path, "gcov_compile_validation", str(e))
                    print(f"      ❌ gcov compile validation error: {e}")
                    self.log_validation_error(
                        driver_path=str(source_path),
                        validation_type="gcov_compile",
                        error_info=f"gcov compile validation error: {e}",
                        exception=e
                    )
                    gcov_ok = False

            # Step 3: afl_fuzz_validation stage.
            if stage_index <= 2 and afl_compile_ok and gcov_ok:
                self.checkpoint_manager.begin_stage(driver_path, "afl_fuzz_validation")

                try:
                    print("   🚀 Stage 3/5: AFL++ fuzzing test (1% seed_test, 10s mutation)...")
                    start_time = time.time()
                    afl_ok, gcda_ok, fuzz_logs = self._validate_fuzzing_and_gcda_with_logging(str(chain_dir))
                    elapsed = time.time() - start_time
                    print(f"      {'✅' if afl_ok else '❌'} AFL++ fuzzing {'ran normally' if afl_ok else 'failed'}")

                    if not afl_ok:
                        error_info = f"AFL++ fuzzing did not reach expected runtime; elapsed {elapsed:.1f}s"
                        self.log_validation_error(
                            driver_path=str(chain_dir),
                            validation_type="afl_fuzzing",
                            error_info=error_info,
                            raw_logs=fuzz_logs
                        )

                    self.checkpoint_manager.complete_stage(driver_path, "afl_fuzz_validation", {
                        "elapsed": elapsed,
                        "afl_ok": afl_ok,
                        "gcda_ok": gcda_ok,
                        "queue_files": len(list(Path(chain_dir / "validation_fuzz_output" / "default" / "queue").glob("*"))) if (chain_dir / "validation_fuzz_output" / "default" / "queue").exists() else 0
                    })
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(driver_path, "afl_fuzz_validation", "Interrupted by user")
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(driver_path, "afl_fuzz_validation", str(e))
                    print(f"      ❌ AFL++ fuzzing validation error: {e}")
                    self.log_validation_error(
                        driver_path=str(chain_dir),
                        validation_type="afl_fuzzing",
                        error_info=f"AFL++ fuzzing validation error: {e}",
                        exception=e,
                        raw_logs=fuzz_logs
                    )
                    afl_ok = False
                    gcda_ok = False

            # Step 4: gcov_replay stage.
            if stage_index <= 3 and afl_compile_ok and gcov_ok:
                self.checkpoint_manager.begin_stage(driver_path, "gcov_replay")

                try:
                    print("   📊 Stage 4/5: gcov validation")
                    print(f"      {'✅' if gcda_ok else '❌'} gcda files {'valid' if gcda_ok else 'invalid'}")

                    if afl_ok and not gcda_ok:
                        self.log_validation_error(
                            driver_path=str(chain_dir),
                            validation_type="gcov_validation",
                            error_info="gcov validation failed: no gcda files detected",
                            raw_logs=fuzz_logs
                        )

                    # Count gcda files.
                    build_script = self.compiler.find_build_script()
                    gcda_count = 0
                    if build_script:
                        build_gcov_dir = build_script.parent.parent.parent / "build_gcov"
                        if build_gcov_dir.exists():
                            gcda_count = len(list(build_gcov_dir.rglob("*.gcda")))

                    self.checkpoint_manager.complete_stage(driver_path, "gcov_replay", {
                        "gcda_files": gcda_count
                    })
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(driver_path, "gcov_replay", "Interrupted by user")
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(driver_path, "gcov_replay", str(e))
                    print(f"      ❌ gcov validation error: {e}")
                    self.log_validation_error(
                        driver_path=str(chain_dir),
                        validation_type="gcov_validation",
                        error_info=f"gcov validation error: {e}",
                        exception=e,
                        raw_logs=fuzz_logs
                    )
            # Step 5: cleanup stage.
            if stage_index <= 4:
                self.checkpoint_manager.begin_stage(driver_path, "cleanup")

                try:
                    print("   🧹 Stage 5/5: Cleaning intermediate files...")
                    self.validator.cleanup_fuzzing_artifacts(str(chain_dir))
                    print("      ✅ Cleanup complete")
                    self.checkpoint_manager.complete_stage(driver_path, "cleanup")
                except KeyboardInterrupt:
                    self.checkpoint_manager.fail_stage(driver_path, "cleanup", "Interrupted by user")
                    raise
                except Exception as e:
                    self.checkpoint_manager.fail_stage(driver_path, "cleanup", str(e))
                    print(f"      ⚠️ Cleanup error: {e}")

        except KeyboardInterrupt:
            print(f"\n⚠ Driver validation interrupted by user: {driver_path}")
            raise

        return (afl_ok, gcov_ok, gcda_ok)

    def _validate_afl_compile_with_logging(self, source_file: str, chain_dir: str) -> bool:
        """Validate AFL++ compilation and log details."""
        try:
            rc, result = self.compiler.compile_aflpp_driver(source_file, chain_dir)
            if rc == 0:
                return True
            else:
                error_info = f"AFL++ compilation failed, rc: {rc}, output: {result[:200]}"
                print(f"         ❌ {error_info}")
                self.log_validation_error(
                    driver_path=source_file,
                    validation_type="afl_compile",
                    error_info=error_info,
                    raw_logs=result
                )
                return False
        except Exception as e:
            error_info = f"AFL++ compilation error: {str(e)}"
            print(f"         ❌ {error_info}")
            self.log_validation_error(
                driver_path=source_file,
                validation_type="afl_compile",
                error_info=error_info,
                exception=e,
                raw_logs=traceback.format_exc()
            )
            return False

    def _validate_gcov_compile_with_logging(self, source_file: str, chain_dir: str) -> bool:
        """Validate gcov compilation and log details."""
        try:
            rc, result = self.compiler.compile_gcov_driver(source_file, chain_dir)
            if rc == 0:
                return True
            else:
                error_info = f"gcov compilation failed, rc: {rc}, output: {result[:200] if result else 'no output'}"
                print(f"         ❌ {error_info}")
                self.log_validation_error(
                    driver_path=source_file,
                    validation_type="gcov_compile",
                    error_info=error_info,
                    raw_logs=result
                )
                return False
        except Exception as e:
            error_info = f"gcov compilation error: {str(e)}"
            print(f"         ❌ {error_info}")
            self.log_validation_error(
                driver_path=source_file,
                validation_type="gcov_compile",
                error_info=error_info,
                exception=e,
                raw_logs=traceback.format_exc()
            )
            return False

    def _validate_fuzzing_and_gcda_with_logging(self, chain_dir: str) -> Tuple[bool, bool, str]:
        """Validate AFL++ fuzzing and gcda file validity, with detailed logs."""
        buffer = io.StringIO()

        class _StdoutTee:
            def __init__(self, original, mirror):
                self.original = original
                self.mirror = mirror

            def write(self, data):
                self.original.write(data)
                self.mirror.write(data)
                return len(data)

            def flush(self):
                self.original.flush()
                self.mirror.flush()

        tee = _StdoutTee(sys.stdout, buffer)

        try:
            with contextlib.redirect_stdout(tee):
                afl_ok, gcda_ok = self.validator._validate_fuzzing_and_gcda(chain_dir)
        except Exception as e:
            raw_logs = buffer.getvalue()
            error_info = f"AFL++ fuzzing and gcda validation error: {str(e)}"
            print(f"         ❌ {error_info}")
            self.log_validation_error(
                driver_path=chain_dir,
                validation_type="afl_fuzzing",
                error_info=error_info,
                exception=e,
                raw_logs=raw_logs
            )
            return False, False, raw_logs

        raw_logs = buffer.getvalue()
        return afl_ok, gcda_ok, raw_logs

    def _update_coverage_list_with_errors(self, validation_results: Dict):
        """Update coverage_list with error markers.

        Marker rules:
        - aflerror: fuzzing runtime < 7s (highest priority; excludes other markers)
        - gcoverror: afl succeeded and gcov compiled, but gcda files not generated (only if afl_ok=True)
        """
        print("\n📝 Updating coverage_list with error markers...")

        if not self.coverage_list_file.exists():
            return

        with open(self.coverage_list_file, "r", encoding="utf-8") as f:
            lines = f.readlines()

        updated_lines = []
        for line in lines:
            driver_path = line.strip()
            if not driver_path:
                continue

            if driver_path in validation_results:
                afl_ok, gcov_ok, gcda_ok = validation_results[driver_path]

                # aflerror: fuzzing runtime < 7s (highest priority).
                if not afl_ok:
                    driver_path += " aflerror"
                # gcoverror: only when afl succeeds and gcov compiles but gcda is missing.
                # Note: only check gcoverror when afl_ok=True to avoid duplicates.
                elif gcov_ok and not gcda_ok:
                    driver_path += " gcoverror"

            updated_lines.append(driver_path + "\n")

        with open(self.coverage_list_file, "w", encoding="utf-8") as f:
            f.writelines(updated_lines)

        print("✅ coverage_list updated")

    def _print_validation_summary(self, validation_results: Dict):
        """Print validation summary."""
        total = len(validation_results)
        afl_success = sum(1 for afl_ok, _, _ in validation_results.values() if afl_ok)
        gcov_success = sum(1 for _, gcov_ok, _ in validation_results.values() if gcov_ok)
        gcda_success = sum(1 for _, _, gcda_ok in validation_results.values() if gcda_ok)

        print(f"\n{'='*80}")
        print("📊 Validation summary:")
        print(f"   - Total drivers: {total}")
        print(f"   - AFL++ compile succeeded: {afl_success}/{total} ({afl_success/total*100:.1f}%)")
        print(f"   - gcov compile succeeded: {gcov_success}/{total} ({gcov_success/total*100:.1f}%)")
        print(f"   - gcda files valid: {gcda_success}/{total} ({gcda_success/total*100:.1f}%)")
        print(f"{'='*80}")

    def _print_final_results(self):
        """Print final results."""
        total_entries = len(self.error_entries)

        with self.stats_lock:
            processed = self.processed_count
            success = self.success_count
            skipped = self.skipped_count

        print(f"\n{'='*80}")
        print("📊 Final results:")
        print(f"   - Total entries: {total_entries}")
        print(f"   - Processed: {processed}")
        print(f"   - Covered successfully: {success}")
        print(f"   - Skipped: {skipped}")
        print(f"   - Success rate: {(success/processed*100):.1f}%" if processed > 0 else "")
        print(f"{'='*80}")
