#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Coverage analysis monitor
Provides detailed logging, token usage stats, and LLM call monitoring
"""

import os
import sys
import json
import time
import subprocess
import threading
import argparse
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from collections import defaultdict
import re

# For Python 3.11+
try:
    import tomllib
# For Python < 3.11
except ImportError:
    try:
        import toml as tomllib
    except ImportError:
        print("Error: install 'toml' (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

# ========================= Data classes =========================

@dataclass
class LLMCallStats:
    """LLM call statistics"""
    total_calls: int = 0
    successful_calls: int = 0
    failed_calls: int = 0
    retry_calls: int = 0
    sanitize_calls: int = 0
    total_prompt_tokens: int = 0
    total_completion_tokens: int = 0
    total_tokens: int = 0
    total_time: float = 0.0
    avg_time_per_call: float = 0.0
    calls_by_model: Dict[str, int] = field(default_factory=dict)
    calls_by_type: Dict[str, int] = field(default_factory=dict)

@dataclass
class ProcessStats:
    """Process execution statistics"""
    start_time: float = 0.0
    end_time: float = 0.0
    elapsed_time: float = 0.0
    exit_code: Optional[int] = None
    blocks_processed: int = 0
    blocks_success: int = 0
    blocks_failed: int = 0
    seeds_generated: int = 0
    drivers_generated: int = 0

# ========================= Monitor class =========================

class CoverageMonitor:
    """Coverage analysis monitor"""
    
    def __init__(self, config_path: Path = Path("config.toml"), verbose: bool = False):
        """
        Initialize monitor
        
        Args:
            config_path: config file path
            verbose: whether to print verbose output
        """
        self.config_path = config_path
        self.verbose = verbose
        self.config = self._load_config()
        
        # Get output_dir from config
        output_dir = self.config.get('general', {}).get('output_dir', '.')
        self.log_dir = Path(output_dir) / "logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        
        # Extract project name
        self.project_name = self._extract_project_name()
        
        # Parameter type (used for filenames)
        self.param_type = None
        
        # Log files
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = self.log_dir / f"monitor_{self.project_name}_{timestamp}.log"
        self.summary_file = self.log_dir / f"summary_{self.project_name}_{timestamp}.json"
        
        # Statistics
        self.llm_stats = LLMCallStats()
        self.process_stats = ProcessStats()
        self.output_buffer = []
        self.lock = threading.Lock()
        
        # Token log paths
        self.token_log_paths = []
        
        print("📊 Coverage analysis monitor started")
        print(f"📁 Project name: {self.project_name}")
        print(f"📂 Log directory: {self.log_dir}")
        print(f"📝 Log file: {self.log_file.name}")
        print(f"📋 Summary file: {self.summary_file.name}")
        print("")

    def _load_config(self) -> dict:
        """Load config file"""
        if not self.config_path.is_file():
            raise FileNotFoundError(f"Config file not found: {self.config_path}")
        with open(self.config_path, "rb") as f:
            return tomllib.load(f)
    
    def _extract_project_name(self) -> str:
        """Extract project name from config"""
        # Prefer project_name from config
        if "general" in self.config and "project_name" in self.config["general"]:
            return self.config["general"]["project_name"]
        
        # Otherwise extract from output_dir path
        if "general" in self.config and "output_dir" in self.config["general"]:
            output_dir = self.config["general"]["output_dir"]
            # Use the last directory name as the project name
            project_name = Path(output_dir).name
            if project_name and project_name != ".":
                return project_name
        
        # Default to "unknown"
        return "unknown"

    def _log(self, message: str, level: str = "INFO", print_to_console: bool = True):
        """
        Write log
        
        Args:
            message: log message
            level: log level
            print_to_console: whether to print to console
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        log_entry = f"[{timestamp}] {level:8} | {message}"
        
        with self.lock:
            # Write log file
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(log_entry + "\n")
            
            # Print to console
            if print_to_console:
                if level == "ERROR":
                    print(f"❌ {message}", file=sys.stderr)
                elif level == "WARNING":
                    print(f"⚠️  {message}")
                elif level == "SUCCESS":
                    print(f"✅ {message}")
                elif level == "DEBUG" and self.verbose:
                    print(f"🔍 {message}")
                elif level == "INFO":
                    print(f"ℹ️  {message}")

    def _parse_token_log(self, log_path: str) -> Dict:
        """
        Parse token log file
        
        Args:
            log_path: token log path
            
        Returns:
            Parsed statistics
        """
        stats = {
            "total_calls": 0,
            "normal_calls": 0,
            "retry_calls": 0,
            "error_calls": 0,
            "sanitize_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "models": defaultdict(int),
            "call_types": defaultdict(int),
            "timestamps": []
        }
        
        if not os.path.exists(log_path):
            return stats
        
        try:
            with open(log_path, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        record = json.loads(line.strip())
                        
                        # Skip summary records
                        if record.get("type") == "summary":
                            # Extract stats from summary
                            if "statistics" in record:
                                summary_stats = record["statistics"]
                                if "llm_calls" in summary_stats:
                                    stats["total_calls"] = max(stats["total_calls"], summary_stats["llm_calls"])
                                if "retries" in summary_stats:
                                    stats["retry_calls"] = max(stats["retry_calls"], summary_stats["retries"])
                                if "errors" in summary_stats:
                                    stats["error_calls"] = max(stats["error_calls"], summary_stats["errors"])
                            continue
                        
                        usage = record.get("usage", {})
                        # Handle records with usage info, including error records
                        if usage or "error" in record:
                            # Accumulate token usage
                            stats["prompt_tokens"] += usage.get("prompt_tokens", 0) if usage else 0
                            stats["completion_tokens"] += usage.get("completion_tokens", 0) if usage else 0
                            stats["total_tokens"] += usage.get("total_tokens", 0) if usage else 0
                            
                            # Count call types
                            call_type = record.get("call_type", "normal")
                            stats["call_types"][call_type] += 1
                            
                            if call_type == "normal":
                                stats["normal_calls"] += 1
                                stats["total_calls"] += 1
                            elif call_type == "retry":
                                stats["retry_calls"] += 1
                                stats["total_calls"] += 1
                            elif call_type == "error":
                                stats["error_calls"] += 1
                            elif call_type == "sanitize":
                                stats["sanitize_calls"] += 1
                                stats["total_calls"] += 1
                            
                            # Count model usage
                            model = record.get("model", "unknown")
                            stats["models"][model] += 1
                            
                            if "ts" in record:
                                stats["timestamps"].append(record["ts"])
                    except json.JSONDecodeError:
                        continue
        except Exception as e:
            self._log(f"Failed to parse token log: {e}", "WARNING")
        
        return stats

    def _update_llm_stats(self, token_stats: Dict):
        """Update LLM stats"""
        with self.lock:
            self.llm_stats.total_calls = token_stats["total_calls"]
            self.llm_stats.successful_calls = token_stats["normal_calls"]
            self.llm_stats.retry_calls = token_stats["retry_calls"]
            self.llm_stats.failed_calls = token_stats["error_calls"]
            self.llm_stats.sanitize_calls = token_stats["sanitize_calls"]
            self.llm_stats.total_prompt_tokens = token_stats["prompt_tokens"]
            self.llm_stats.total_completion_tokens = token_stats["completion_tokens"]
            self.llm_stats.total_tokens = token_stats["total_tokens"]
            
            for model, count in token_stats["models"].items():
                self.llm_stats.calls_by_model[model] = count
            
            for call_type, count in token_stats["call_types"].items():
                self.llm_stats.calls_by_type[call_type] = count

    def _parse_output_line(self, line: str):
        """Parse output line to extract stats"""
        line = line.strip()
        
        # Parse processing progress
        match = re.search(r'\[(\d+)/(\d+)\]', line)
        if match:
            current, total = int(match.group(1)), int(match.group(2))
            self.process_stats.blocks_processed = current
            
            if "✅" in line:
                self.process_stats.blocks_success += 1
            elif "❌" in line:
                self.process_stats.blocks_failed += 1
        
        # Parse seed generation
        if "Seeds generated:" in line or "seeds_generated:" in line:
            match = re.search(r'(\d+)', line)
            if match:
                self.process_stats.seeds_generated = int(match.group(1))
        
        # Parse driver generation
        if "Driver generation succeeded" in line or "driver generated" in line or "Fuzz driver saved" in line:
            self.process_stats.drivers_generated += 1
        
        
        # Parse LLM call stats
        if "Total calls" in line and ":" in line:
            match = re.search(r':\s*(\d+)', line)
            if match:
                calls = int(match.group(1))
                if calls > self.llm_stats.total_calls:
                    self.llm_stats.total_calls = calls
        
        if "Retry calls" in line and ":" in line:
            match = re.search(r':\s*(\d+)', line)
            if match:
                self.llm_stats.retry_calls = int(match.group(1))

    def _monitor_output(self, process: subprocess.Popen, script_name: str):
        """
        Monitor process output
        
        Args:
            process: child process
            script_name: script name
        """
        while True:
            line = process.stdout.readline()
            if not line:
                break
            
            line_decoded = line.decode('utf-8', errors='replace')
            self.output_buffer.append(line_decoded)
            
            # Parse output line
            self._parse_output_line(line_decoded)
            
            # Log output
            self._log(f"[{script_name}] {line_decoded.rstrip()}", "OUTPUT", 
                     print_to_console=self.verbose)
            
            # Display important info in real time
            if not self.verbose:
                # Show progress and key results
                if any(keyword in line_decoded for keyword in 
                      ["✅", "❌", "Complete", "Failed", "Error", "Success", "Token", "📊", "📈", "[", "]"]):
                    print(line_decoded.rstrip())

    def run_script(self, script_name: str, script_args: List[str] = None) -> int:
        """
        Run script and monitor
        
        Args:
            script_name: script name ('harness' or 'seed')
            script_args: script arguments
            
        Returns:
            Script exit code
        """
        # Determine script path and token log path
        if script_name == "harness":
            script_path = "auto_coverage.py"
            base_dir = self.config['next_round']['new_driver_base_dir']
            token_log = os.path.join(base_dir, "token_usage.jsonl")
        elif script_name == "seed":
            script_path = "auto_seed.py"
            base_dir = self.config['next_round']['new_seeds_dir']
            token_log = os.path.join(base_dir, "token", "token_usage.jsonl")
        else:
            self._log(f"Unknown script: {script_name}", "ERROR")
            return 1
        
        self.token_log_paths.append(token_log)
        
        # Launch subprocess with unbuffered mode
        cmd = ["python", "-u", script_path]
        if script_args:
            cmd.extend(script_args)
        
        self._log(f"Starting script: {' '.join(cmd)}", "INFO")
        self._log(f"Token log: {token_log}", "INFO")
        
        # Record start time
        self.process_stats.start_time = time.time()
        
        # Start process
        try:
            env_vars = {**os.environ, "TOKEN_LOG": token_log, "PYTHONUNBUFFERED": "1"}

            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env_vars,
                bufsize=0
            )
            
            # Monitor output
            monitor_thread = threading.Thread(
                target=self._monitor_output,
                args=(process, script_name)
            )
            monitor_thread.start()
            
            # Wait for process to finish
            exit_code = process.wait()
            monitor_thread.join()
            
            # Record end time
            self.process_stats.end_time = time.time()
            self.process_stats.elapsed_time = self.process_stats.end_time - self.process_stats.start_time
            self.process_stats.exit_code = exit_code
            
            # Parse token log
            token_stats = self._parse_token_log(token_log)
            self._update_llm_stats(token_stats)
            
            if exit_code == 0:
                self._log(f"Script {script_name} completed successfully", "SUCCESS")
            else:
                self._log(f"Script {script_name} failed with exit code: {exit_code}", "ERROR")
            
            return exit_code
            
        except Exception as e:
            self._log(f"Error while running script: {e}", "ERROR")
            return 1

    def print_summary(self):
        """Print execution summary"""
        print("\n" + "="*70)
        print("📊 Execution Summary")
        print("="*70)
        
        # Execution stats
        print("\n⏱️  Execution Time:")
        print(f"  - Total elapsed: {self.process_stats.elapsed_time:.2f} seconds")
        if self.process_stats.start_time > 0:
            print(f"  - Start time: {datetime.fromtimestamp(self.process_stats.start_time).strftime('%Y-%m-%d %H:%M:%S')}")
        if self.process_stats.end_time > 0:
            print(f"  - End time: {datetime.fromtimestamp(self.process_stats.end_time).strftime('%Y-%m-%d %H:%M:%S')}")
        
        # Processing stats
        print("\n📈 Processing Stats:")
        if self.process_stats.blocks_processed > 0:
            print(f"  - Blocks processed: {self.process_stats.blocks_processed}")
            print(f"  - Success: {self.process_stats.blocks_success}")
            print(f"  - Failed: {self.process_stats.blocks_failed}")
            success_rate = (self.process_stats.blocks_success / self.process_stats.blocks_processed) * 100
            print(f"  - Success rate: {success_rate:.1f}%")
        
        if self.process_stats.seeds_generated > 0:
            print(f"  - Seeds generated: {self.process_stats.seeds_generated}")
        if self.process_stats.drivers_generated > 0:
            print(f"  - Drivers generated: {self.process_stats.drivers_generated}")
        
        # LLM stats
        print("\n🤖 LLM Usage Stats:")
        print(f"  - Total calls: {self.llm_stats.total_calls}")
        if self.llm_stats.total_calls > 0:
            print(f"  - Normal calls: {self.llm_stats.successful_calls}")
            print(f"  - Retry calls: {self.llm_stats.retry_calls}")
            print(f"  - Failed calls: {self.llm_stats.failed_calls}")
            if self.llm_stats.sanitize_calls > 0:
                print(f"  - Sanitize calls: {self.llm_stats.sanitize_calls}")
            
            if self.llm_stats.retry_calls > 0:
                retry_rate = (self.llm_stats.retry_calls / self.llm_stats.total_calls) * 100
                print(f"  - Retry rate: {retry_rate:.1f}%")
        
        print("\n📊 Token Usage:")
        print(f"  - Prompt tokens: {self.llm_stats.total_prompt_tokens:,}")
        print(f"  - Completion tokens: {self.llm_stats.total_completion_tokens:,}")
        print(f"  - Total tokens: {self.llm_stats.total_tokens:,}")
        
        if self.llm_stats.total_calls > 0:
            avg_prompt = self.llm_stats.total_prompt_tokens / self.llm_stats.total_calls
            avg_completion = self.llm_stats.total_completion_tokens / self.llm_stats.total_calls
            print(f"  - Avg prompt tokens/call: {avg_prompt:.1f}")
            print(f"  - Avg completion tokens/call: {avg_completion:.1f}")
        
        if self.llm_stats.calls_by_model:
            print("\n📱 Model usage distribution:")
            for model, count in self.llm_stats.calls_by_model.items():
                if self.llm_stats.total_calls > 0:
                    percentage = (count / self.llm_stats.total_calls) * 100
                    print(f"  - {model}: {count} calls ({percentage:.1f}%)")
                else:
                    print(f"  - {model}: {count} calls")
        
        if self.llm_stats.calls_by_type:
            print("\n📊 Call type distribution:")
            for call_type, count in self.llm_stats.calls_by_type.items():
                print(f"  - {call_type}: {count} calls")
        
        # Performance metrics
        if self.process_stats.blocks_processed > 0:
            print("\n⚡ Performance Metrics:")
            time_per_block = self.process_stats.elapsed_time / self.process_stats.blocks_processed
            print(f"  - Avg processing time/block: {time_per_block:.2f} seconds")
            
            if self.llm_stats.total_calls > 0:
                calls_per_block = self.llm_stats.total_calls / self.process_stats.blocks_processed
                print(f"  - Avg LLM calls/block: {calls_per_block:.1f}")
                
                tokens_per_block = self.llm_stats.total_tokens / self.process_stats.blocks_processed
                print(f"  - Avg token usage/block: {tokens_per_block:.1f}")
        
        # Log file locations
        print("\n📁 Log files:")
        print(f"  - Monitor log: {self.log_file}")
        print(f"  - Summary file: {self.summary_file}")
        
        print("="*70)

    def save_summary(self):
        """Save execution summary to file"""
        summary = {
            "timestamp": datetime.now().isoformat(),
            "project_name": self.project_name,
            "param_type": self.param_type,
            "config_file": str(self.config_path),
            "log_dir": str(self.log_dir),
            "execution": {
                "start_time": self.process_stats.start_time,
                "end_time": self.process_stats.end_time,
                "elapsed_time": self.process_stats.elapsed_time,
                "exit_code": self.process_stats.exit_code
            },
            "processing": {
                "blocks_processed": self.process_stats.blocks_processed,
                "blocks_success": self.process_stats.blocks_success,
                "blocks_failed": self.process_stats.blocks_failed,
                "success_rate": (self.process_stats.blocks_success / self.process_stats.blocks_processed * 100) 
                                if self.process_stats.blocks_processed > 0 else 0,
                "seeds_generated": self.process_stats.seeds_generated,
                "drivers_generated": self.process_stats.drivers_generated
            },
            "llm_stats": {
                "total_calls": self.llm_stats.total_calls,
                "successful_calls": self.llm_stats.successful_calls,
                "retry_calls": self.llm_stats.retry_calls,
                "failed_calls": self.llm_stats.failed_calls,
                "sanitize_calls": self.llm_stats.sanitize_calls,
                "retry_rate": (self.llm_stats.retry_calls / self.llm_stats.total_calls * 100) 
                             if self.llm_stats.total_calls > 0 else 0,
                "total_prompt_tokens": self.llm_stats.total_prompt_tokens,
                "total_completion_tokens": self.llm_stats.total_completion_tokens,
                "total_tokens": self.llm_stats.total_tokens,
                "calls_by_model": dict(self.llm_stats.calls_by_model),
                "calls_by_type": dict(self.llm_stats.calls_by_type)
            },
            "token_log_paths": self.token_log_paths,
            "log_file": str(self.log_file),
            "output_dir": str(self.config.get('general', {}).get('output_dir', '.'))
        }
        
        with open(self.summary_file, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
        
        self._log(f"Summary saved to: {self.summary_file}", "SUCCESS")

# ========================= Main program =========================

def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description="Coverage analysis monitor - monitors auto_coverage.py (harness mode) and auto_seed.py execution"
    )
    
    parser.add_argument(
        "script",
        choices=["harness", "seed"],
        help="Script to run: harness (auto_coverage.py) or seed (auto_seed.py)"
    )
    
    parser.add_argument(
        "--start-block",
        type=int,
        default=0,
        help="Start block index"
    )

    parser.add_argument(
        "--cpu-cores",
        type=int,
        help="CPU cores passed to auto_coverage.py (same as --cpu-cores)"
    )
    
    parser.add_argument(
        "--workers",
        type=int,
        help="Number of parallel worker processes (only for auto_seed.py)"
    )

    parser.add_argument(
        "--max-jobs",
        type=int,
        help="Cores per child process (passed to auto_coverage.py --max-jobs, default 4)"
    )

    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show verbose output"
    )
    
    parser.add_argument(
        "--config",
        type=str,
        default="config.toml",
        help="Config file path"
    )
    
    args = parser.parse_args()
    
    # Create monitor
    try:
        monitor = CoverageMonitor(
            config_path=Path(args.config),
            verbose=args.verbose
        )
    except FileNotFoundError as e:
        print(f"❌ {e}", file=sys.stderr)
        sys.exit(1)
    
    # Build script args
    harness_args: List[str] = []
    seed_args: List[str] = []
    
    if args.start_block > 0:
        harness_args.extend(["--start-block", str(args.start_block)])
        seed_args.extend(["--start-block", str(args.start_block)])

    if args.cpu_cores:
        harness_args.extend(["--cpu-cores", str(args.cpu_cores)])

    if args.max_jobs:
        harness_args.extend(["--max-jobs", str(args.max_jobs)])

    if args.workers:
        seed_args.extend(["--workers", str(args.workers)])

    if args.verbose:
        seed_args.append("-v")
    
    # Run script
    exit_code = 0

    try:
        if args.script == "harness":
            monitor.param_type = "harness"
            # Update filenames to include parameter type
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            monitor.log_file = monitor.log_dir / f"monitor_{monitor.project_name}_harness_{timestamp}.log"
            monitor.summary_file = monitor.log_dir / f"summary_{monitor.project_name}_harness_{timestamp}.json"
            exit_code = monitor.run_script("harness", harness_args)

        elif args.script == "seed":
            monitor.param_type = "seed"
            # Update filenames to include parameter type
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            monitor.log_file = monitor.log_dir / f"monitor_{monitor.project_name}_seed_{timestamp}.log"
            monitor.summary_file = monitor.log_dir / f"summary_{monitor.project_name}_seed_{timestamp}.json"
            exit_code = monitor.run_script("seed", seed_args)

    except KeyboardInterrupt:
        monitor._log("Execution interrupted by user", "WARNING")
        exit_code = 130
    except Exception as e:
        monitor._log(f"Error during execution: {e}", "ERROR")
        exit_code = 1
    finally:
        # Print and save summary
        monitor.print_summary()
        monitor.save_summary()
    
    sys.exit(exit_code)

if __name__ == "__main__":
    main()
