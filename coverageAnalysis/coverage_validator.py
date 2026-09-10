#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Coverage Validator Module
Handles fuzzing execution, coverage analysis, and driver validation.
"""

import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from threading import Lock

try:
    from fuzzing_compiler import FuzzingCompiler
except ImportError:
    from .fuzzing_compiler import FuzzingCompiler


class CoverageValidator:
    """Handler for fuzzing execution and coverage validation."""

    # AFL fuzzing time threshold in seconds (shared).
    AFL_FUZZ_TIME_THRESHOLD = 7

    # CPU core allocator (class-level shared).
    _cpu_lock = Lock()
    _next_cpu_id = 0
    # Use sched_getaffinity to get available CPU cores.
    # Avoid allocating CPU IDs that are not accessible in container/cgroup environments.
    try:
        _max_cpu = len(os.sched_getaffinity(0))
    except AttributeError:
        # Windows or systems without sched_getaffinity fallback to cpu_count.
        _max_cpu = os.cpu_count() or 64

    def __init__(self, config: dict, script_dir: Path, compiler: FuzzingCompiler):
        """
        Initialize the coverage validator.
        
        Args:
            config: Configuration dictionary.
            script_dir: Script directory path.
            compiler: FuzzingCompiler instance.
        """
        self.config = config
        self.script_dir = script_dir
        self.compiler = compiler
        
        # Key paths from config.
        self.seed_test = config['next_round']['seed_test']
        self.output_dir = config['general']['output_dir']
        self.json_path = Path(self.output_dir) / "get_info_for_LLM.json"
        
        # Script paths.
        self.run_coverage_script = str(script_dir / "collect_coverage.py")
        self.check_line_script = str(script_dir / "check_line.py")
        
        # Path discovery tracking.
        self.path_discoveries = {}  # {chain_dir: paths_found}
        self.path_discoveries_lock = Lock()

    @classmethod
    def _allocate_cpu_core(cls) -> int:
        """
        Allocate a CPU core ID (thread-safe).

        Note: AFL_NO_AFFINITY is enabled in the current version, so this method is unused.
        Kept for future performance tuning (disable AFL_NO_AFFINITY and enable -b).

        Returns:
            CPU core ID (0 to max_cpu-1) based on available affinity mask.
        """
        with cls._cpu_lock:
            cpu_id = cls._next_cpu_id % cls._max_cpu
            cls._next_cpu_id += 1
            return cpu_id

    def run_command(self, command: List[str], cwd=None, timeout: int = None, 
                   env=None) -> Tuple[int, str]:
        """
        Run a command and return exit code and output.
        
        Args:
            command: Command list.
            cwd: Working directory.
            timeout: Timeout in seconds.
            env: Environment variables dict.
            
        Returns:
            (return_code, output_string)
        """
        try:
            result = subprocess.run(
                command,
                cwd=cwd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
                timeout=timeout
            )
            return result.returncode, result.stdout
        except subprocess.TimeoutExpired:
            return -1, f"Command timed out ({timeout}s)"
        except Exception as e:
            return -1, f"Command failed: {str(e)}"
    
    def parse_fuzzer_stats(self, chain_dir: str) -> Optional[int]:
        """
        Parse the AFL++ fuzzer_stats file to get path count.
        
        Args:
            chain_dir: Chain directory path.
            
        Returns:
            Path count, or None if parsing fails.
        """
        chain_path = Path(chain_dir)
        stats_file = chain_path / "aflpp_output" / "default" / "fuzzer_stats"
        
        if not stats_file.exists():
            return None
        
        try:
            with open(stats_file, 'r') as f:
                content = f.read()
            
            # Find corpus_count field.
            match = re.search(r'^corpus_count\s*:\s*(\d+)', content, re.MULTILINE)
            if match:
                paths_count = int(match.group(1))
                print(f"   Discovered path count: {paths_count}")
                return paths_count
        
        except Exception as e:
            print(f"⚠ Failed to parse fuzzer_stats: {e}")
        
        return None
    
    def _extract_fuzzing_times(self, stats_file: Path) -> Tuple[Optional[float], Optional[float]]:
        """
        Extract fuzz_time and run_time from fuzzer_stats.
        
        Args:
            stats_file: fuzzer_stats file path.
        
        Returns:
            (fuzz_time, run_time); None values if parsing fails.
        """
        if not stats_file.exists():
            return None, None
        
        fuzz_time = None
        run_time = None
        
        try:
            with open(stats_file, 'r') as f:
                for line in f:
                    if ':' not in line:
                        continue
                    key, value = line.split(':', 1)
                    key = key.strip()
                    value = value.strip()
                    
                    if key == "fuzz_time":
                        fuzz_time = float(value)
                    elif key == "run_time":
                        run_time = float(value)
            
            return fuzz_time, run_time
        
        except Exception as e:
            print(f"⚠ Failed to read fuzz_time/run_time ({stats_file}): {e}")
            return None, None
    
    def run_aflpp_fuzzing(self, chain_dir: str, driver_bin: str, 
                         timeout_sec: int = 300) -> Tuple[int, str]:
        """
        Run AFL++ fuzzing.
        
        Args:
            chain_dir: Chain directory path.
            driver_bin: Driver binary path.
            timeout_sec: Fuzzing timeout in seconds.
            
        Returns:
            (return_code, result_message)
        """
        chain_path = Path(chain_dir)
        driver_path = Path(driver_bin)
        
        if not driver_path.exists():
            return 1, f"Driver file not found: {driver_bin}"
        
        print(f"🚀 Starting AFL++ fuzzing ({timeout_sec}s): {chain_dir}")
        
        # Set AFL++ fuzzing environment.
        fuzz_dir = chain_path / "aflpp_output"
        fuzz_dir.mkdir(exist_ok=True)
        
        # Create a unified input directory.
        unified_input_dir = chain_path / "unified_inputs"
        unified_input_dir.mkdir(exist_ok=True)
        
        # Prepare seeds.
        seed_test_dir = Path(self.seed_test)
        if not seed_test_dir.exists():
            seed_test_dir = Path(self.config.get("next_round", {}).get("seed_path", ""))
        
        if not seed_test_dir.exists():
            return 1, f"Seed directory not found: {seed_test_dir}"
        
        # Collect and select a fixed 10% of seed_test as unified input.
        seed_files = []
        for seed_file in seed_test_dir.glob("*"):
            if seed_file.is_file() and seed_file.stat().st_size > 0:
                seed_files.append(seed_file)
        
        if not seed_files:
            return 1, f"No valid files in seed directory: {seed_test_dir}"
        
        # Sort for consistency, then take top 10%.
        seed_files.sort(key=lambda x: x.name)
        target_count = max(1, len(seed_files) // 10)
        selected_files = seed_files[:target_count]
        
        # Copy selected seeds into the unified input directory.
        copied = 0
        for seed_file in selected_files:
            target = unified_input_dir / seed_file.name
            if not target.exists() or target.stat().st_size != seed_file.stat().st_size:
                shutil.copy2(seed_file, target)
            copied += 1
        
        print(f"   Unified input: copied {copied}/{len(seed_files)} seeds (fixed 10%): {unified_input_dir}")
        input_dir = unified_input_dir

        # Set environment variables.
        env = os.environ.copy()
        env['AFL_SKIP_CPUFREQ'] = '1'
        env['AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES'] = '1'
        env['AFLPP_PATH'] = '/root/AFLplusplus'
        # Add AFL_NO_AFFINITY to avoid CPU binding races.
        env['AFL_NO_AFFINITY'] = '1'

        # Build AFL++ command.
        # AFL_NO_AFFINITY is enabled, so do not pass -b.
        # Avoid "CPU XX not found" when CPU IDs exceed the affinity mask in containers.
        fuzz_cmd = [
            "afl-fuzz",
            "-V", str(timeout_sec),
            "-i", str(input_dir),
            "-o", str(fuzz_dir),
            "-t", "3000",
            "-m", "none",
            str(driver_path)
        ]
        
        # Set safety timeout.
        safety_timeout = timeout_sec + 500
        
        start_time = time.time()
        rc, output = self.run_command(fuzz_cmd, cwd=chain_path, timeout=safety_timeout, env=env)
        elapsed = time.time() - start_time
        
        # Check whether AFL++ finished normally.
        if rc == 0:
            print(f"✅ AFL++ completed normally ({elapsed:.1f}s): {chain_dir}")
            return 0, f"AFL++ completed normally ({elapsed:.1f}s)"
        elif "timeout" in output.lower() or "time out" in output.lower():
            if elapsed >= timeout_sec:
                print(f"✅ AFL++ ran long enough ({elapsed:.1f}s >= {timeout_sec}s): {chain_dir}")
                return 0, f"AFL++ ran long enough ({elapsed:.1f}s)"
            else:
                print(f"⚠ AFL++ timed out unexpectedly ({elapsed:.1f}s < {timeout_sec}s): {chain_dir}")
                return 1, f"AFL++ unexpected timeout: {output}"
        else:
            # Check for real errors.
            has_real_error = any(keyword in output.lower() for keyword in [
                'error', 'failed', 'segmentation', 'crash', 'abort'
            ])
            
            if has_real_error:
                error_lines = [line for line in output.split('\n') if line.strip() and
                            any(keyword in line.lower() for keyword in
                            ['error', 'failed', 'segmentation', 'crash', 'abort'])]
                if error_lines:
                    print(f"❌ AFL++ error output:")
                    for line in error_lines[:3]:
                        print(f"      {line}")
            
            print(f"⚠ AFL++ exited abnormally (rc={rc}, time:{elapsed:.1f}s): {chain_dir}")
            return rc, "AFL++ exited abnormally"
    
    def run_coverage_analysis(self, chain_dir: str) -> Tuple[int, str]:
        """
        Run coverage analysis.
        
        Args:
            chain_dir: Chain directory path.
            
        Returns:
            (return_code, output_message)
        """
        chain_path = Path(chain_dir)
        driver_bin = chain_path / "cov_synthesized_driver"
        
        print(f"📊 Running coverage analysis: {chain_dir}")
        
        cmd = ["python3", self.run_coverage_script, chain_dir, str(driver_bin)]
        
        coverage_timeout = 1200
        print(f"   Coverage analysis timeout: {coverage_timeout}s")
        
        rc, output = self.run_command(cmd, cwd=self.script_dir, timeout=coverage_timeout)
        
        if output:
            print("📋 Coverage analysis output:")
            for line in output.split('\n'):
                if line.strip():
                    print(f"      {line}")
        
        if rc == 0:
            print(f"✅ Coverage analysis completed: {chain_dir}")
            return 0, output
        else:
            print(f"❌ Coverage analysis failed (rc={rc}): {chain_dir}")
            return rc, output
    
    def check_line_coverage(self, chain_dir: str, target_info: Dict) -> Tuple[bool, str]:
        """
        Check whether the target line is covered.
        
        Args:
            chain_dir: Chain directory path.
            target_info: Target info dict.
            
        Returns:
            (covered, coverage_result_description)
        """
        chain_path = Path(chain_dir)
        lcov_info = chain_path / "coverage_output" / "coverage_total.info"
        
        if not lcov_info.exists():
            return False, f"LCOV info file not found: {lcov_info}"
        
        print(f"🔍 Checking target line coverage: {target_info['target_line']} in {target_info['source_file']}")
        
        cmd = [
            "python3", self.check_line_script,
            str(self.json_path),
            str(lcov_info),
            str(target_info['target_line']),
            target_info['source_file']
        ]
        
        rc, output = self.run_command(cmd)
        
        if output:
            print("📋 Target line check output:")
            for line in output.split('\n'):
                if line.strip():
                    print(f"      {line}")
        
        if rc == 0:
            print(f"✅ Target line fully covered: {chain_dir}")
            return True, "Fully covered"
        else:
            # Parse output to check partial coverage.
            lines = output.split('\n')
            covered_count = 0
            total_count = 0
            
            for line in lines:
                if "covered lines" in line.lower():
                    covered_count = int(line.split(":")[-1].strip())
                elif "total lines" in line.lower():
                    total_count = int(line.split(":")[-1].strip())
            
            if covered_count > 0:
                print(f"🔄 Target line partially covered ({covered_count}/{total_count}): {chain_dir}")
                return True, f"Partially covered ({covered_count}/{total_count})"
            else:
                print(f"❌ Target line not covered: {chain_dir}")
                return False, "Not covered"
    
    def cleanup_fuzzing_artifacts(self, chain_dir: str):
        """
        Clean up fuzzing intermediate artifacts.
        
        Args:
            chain_dir: Chain directory path.
        """
        chain_path = Path(chain_dir)
        
        cleanup_patterns = [
            "aflpp_output",
            "unified_inputs",
            "validation_input",
            "validation_fuzz_output",
            "short_fuzz_output",
            "crashes",
            "coverage_output/seeds",
            "*.profraw",
            "*.profdata",
            "temp_input_*",
            "crash-*",
            "leak-*",
            "oom-*",
            "timeout-*",
            "aflpp_synthesized_driver*",
            "gcov_synthesized_driver*"
        ]
        
        try:
            for pattern in cleanup_patterns:
                if pattern.startswith("coverage_output/"):
                    target = chain_path / pattern
                    if target.exists():
                        if target.is_dir():
                            shutil.rmtree(target, ignore_errors=True)
                        else:
                            target.unlink(missing_ok=True)
                elif "*" in pattern:
                    for item in chain_path.glob(pattern):
                        if item.is_file():
                            item.unlink(missing_ok=True)
                else:
                    target = chain_path / pattern
                    if target.exists():
                        if target.is_dir():
                            shutil.rmtree(target, ignore_errors=True)
                        else:
                            target.unlink(missing_ok=True)
            
            print(f"🧹 AFL++ cleanup complete: {chain_dir}")
        
        except Exception as e:
            print(f"⚠ Cleanup warning: {e}")
    
    def validate_single_driver(self, driver_path: str, index: int, 
                              total: int) -> Optional[Tuple[bool, bool, bool]]:
        """
        Validate a single driver.
        
        Args:
            driver_path: Driver file path.
            index: Current index.
            total: Total count.
            
        Returns:
            (afl_ok, gcov_ok, gcda_ok) or None
        """
        print(f"\n🔍 [{index}/{total}] Validating: {driver_path}")
        
        source_path = Path(driver_path)
        if not source_path.exists():
            print("   ⚠️ Source file not found, skipping")
            return (False, False, False)
        
        chain_dir = source_path.parent
        
        # Step 1: validate AFL++ compilation.
        afl_compile_ok = self._validate_afl_compile(str(source_path), str(chain_dir))
        
        # Step 2: validate gcov compilation.
        gcov_ok = self._validate_gcov_compile(str(source_path), str(chain_dir))
        
        # Step 3: AFL++ fuzzing test (1% seed_test, 15s mutation, 180s total timeout).
        afl_ok = False
        gcda_ok = False
        if afl_compile_ok and gcov_ok:
            afl_ok, gcda_ok = self._validate_fuzzing_and_gcda(str(chain_dir))
        
        # Step 4: clean intermediate files.
        self.cleanup_fuzzing_artifacts(str(chain_dir))
        
        return (afl_ok, gcov_ok, gcda_ok)
    
    def _validate_afl_compile(self, source_file: str, chain_dir: str) -> bool:
        """Validate AFL++ compilation."""
        print("   🔨 Validating AFL++ compilation...")
        rc, result = self.compiler.compile_aflpp_driver(source_file, chain_dir)
        if rc == 0:
            return True
        else:
            print(f"      ❌ AFL++ compilation failed: {result[:100]}")
            return False
    
    def _validate_gcov_compile(self, source_file: str, chain_dir: str) -> bool:
        """Validate gcov compilation."""
        print("   🔨 Validating gcov compilation...")
        rc, result = self.compiler.compile_gcov_driver(source_file, chain_dir)
        if rc == 0:
            return True
        else:
            print(f"      ❌ gcov compilation failed: {result[:100] if result else 'no output'}")
            return False
    
    def _validate_fuzzing_and_gcda(self, chain_dir: str) -> Tuple[bool, bool]:
        """
        Validate AFL++ fuzzing and check gcda file validity.

        Args:
            chain_dir: Chain directory path.

        Returns:
            (afl_ok, gcda_ok)
            - afl_ok: whether fuzzing reached 7s effective mutation within 15s window
            - gcda_ok: whether gcda files were generated
        """
        print("   🚀 AFL++ fuzzing test (1% seed_test, 15s mutation)...")

        try:
            chain_path = Path(chain_dir)
            aflpp_driver = chain_path / "aflpp_synthesized_driver"
            gcov_driver = chain_path / "gcov_synthesized_driver"

            if not aflpp_driver.exists() or not gcov_driver.exists():
                error_msg = "Driver file not found"
                if not aflpp_driver.exists():
                    error_msg += f": {aflpp_driver}"
                if not gcov_driver.exists():
                    error_msg += f", {gcov_driver}"
                print(f"      ❌ {error_msg}")
                return False, False

            # Prepare 1% seed_test.
            seed_test_dir = Path(self.seed_test)
            if not seed_test_dir.exists():
                seed_test_dir = Path(self.config.get("next_round", {}).get("seed_path", ""))

            if not seed_test_dir.exists():
                print("      ❌ Seed directory not found")
                return False, False

            seed_files = [f for f in seed_test_dir.glob("*") if f.is_file() and f.stat().st_size > 0]
            if not seed_files:
                print("      ❌ Seed directory is empty")
                return False, False

            # Sort and take 1%, at most 50 files.
            seed_files.sort(key=lambda x: x.name)
            target_count = max(1, min(50, len(seed_files) // 100))
            selected_seeds = seed_files[:target_count]

            # Copy to temporary directory.
            temp_input = chain_path / "validation_input"
            temp_input.mkdir(exist_ok=True)

            for seed in selected_seeds:
                shutil.copy2(seed, temp_input / seed.name)

            print(f"      Prepared {len(selected_seeds)} seeds (1% of {len(seed_files)})")

            # Run AFL++ fuzzing (15s mutation, 180s total timeout).
            fuzz_output = chain_path / "validation_fuzz_output"
            fuzz_output.mkdir(exist_ok=True)

            env = os.environ.copy()
            env['AFL_SKIP_CPUFREQ'] = '1'
            env['AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES'] = '1'
            # Add AFL_NO_AFFINITY to avoid CPU binding races.
            env['AFL_NO_AFFINITY'] = '1'

            # AFL_NO_AFFINITY is enabled, so do not pass -b.
            fuzz_cmd = [
                "afl-fuzz",
                "-V", "15",  # 15s mutation time
                "-i", str(temp_input),
                "-o", str(fuzz_output),
                "-t", "3000",
                "-m", "none",
                str(aflpp_driver)
            ]

            start_time = time.time()
            rc, output = self.run_command(fuzz_cmd, cwd=chain_path, timeout=180, env=env)
            wall_elapsed = time.time() - start_time
            stats_file = fuzz_output / "default" / "fuzzer_stats"

            if rc != 0:
                print(f"      ❌ AFL++ fuzzing process exited abnormally (rc={rc}, wall {wall_elapsed:.1f}s)")
                if output:
                    print("         ↳ AFL output summary:")
                    for line in output.splitlines()[:5]:
                        if line.strip():
                            print(f"           {line}")
                return False, False

            fuzz_time, run_time = self._extract_fuzzing_times(stats_file)
            measurement_label = "Wall time"
            elapsed_time = wall_elapsed

            if fuzz_time is not None:
                measurement_label = "Effective mutation time"
                elapsed_time = fuzz_time
            elif run_time is not None:
                measurement_label = "AFL run_time"
                elapsed_time = run_time
            else:
                print("      ⚠️ Failed to parse fuzz_time/run_time from fuzzer_stats; using wall time")

            # Use the unified time threshold constant.
            fuzz_threshold = self.AFL_FUZZ_TIME_THRESHOLD
            afl_ok = elapsed_time >= fuzz_threshold

            if (not afl_ok and fuzz_time is not None and run_time is not None and
                    fuzz_time < fuzz_threshold and run_time >= fuzz_threshold):
                afl_ok = True
                measurement_label = "AFL run_time (relaxed)"
                elapsed_time = run_time
                print(f"      ℹ️ AFL run_time reached {run_time:.1f}s; effective mutation time {fuzz_time:.1f}s < {fuzz_threshold}s, still passing")

            if not afl_ok:
                print(f"      ❌ AFL++ fuzzing abnormal: {measurement_label} {elapsed_time:.1f}s < {fuzz_threshold}s (may be stuck in init)")
                return False, False

            print(f"      ✅ AFL++ fuzzing ran normally for {elapsed_time:.1f}s (≥{fuzz_threshold}s, {measurement_label})")

            # Check whether AFL++ generated corpus.
            queue_dir = fuzz_output / "default" / "queue"
            if not queue_dir.exists():
                print("      ❌ AFL++ queue directory not found")
                return afl_ok, False

            queue_files = list(queue_dir.glob("*"))
            if not queue_files:
                print("      ❌ AFL++ queue is empty")
                return afl_ok, False

            # Remove all .gcda files under build_gcov.
            print("   🧽 Clearing .gcda files under build_gcov...")

            build_script = self.compiler.find_build_script()
            if build_script:
                build_gcov_dir = build_script.parent.parent.parent / "build_gcov"

                if build_gcov_dir.exists():
                    for gcda_file in build_gcov_dir.rglob("*.gcda"):
                        try:
                            gcda_file.unlink()
                        except Exception as e:
                            print(f"      ⚠️ Unable to delete {gcda_file}: {e}")
                    print(f"      ✅ Cleared build_gcov directory: {build_gcov_dir}")
                else:
                    print(f"      ⚠️ build_gcov directory not found: {build_gcov_dir}")
            else:
                print("      ⚠️ Build script not found; cannot determine build_gcov directory")

            # Run gcov_driver using generated corpus.
            print("   📊 Running gcov_driver to generate gcda...")

            env_gcov = os.environ.copy()

            for seed_file in queue_files[:10]:  # Only test first 10.
                try:
                    cmd = [str(gcov_driver), str(seed_file)]
                    rc, _ = self.run_command(cmd, cwd=chain_path, timeout=60, env=env_gcov)
                    if rc != 0:
                        print(f"      ⚠️ gcov_driver failed, rc: {rc}, seed: {seed_file}")
                except Exception as e:
                    print(f"      ⚠️ gcov_driver exception, seed: {seed_file}, error: {e}")

            # Check for .gcda files under build_gcov.
            gcda_ok = False
            if build_script and build_gcov_dir and build_gcov_dir.exists():
                gcda_files = list(build_gcov_dir.rglob("*.gcda"))
                if gcda_files:
                    print(f"      ✅ Detected {len(gcda_files)} gcda files under build_gcov")
                    gcda_ok = True
                else:
                    print("      ❌ No gcda files under build_gcov")
            else:
                print("      ⚠️ Unable to verify gcda files (build_gcov directory missing)")

            return afl_ok, gcda_ok

        except Exception as e:
            print(f"      ❌ AFL++ fuzzing validation error: {e}")
            return False, False
