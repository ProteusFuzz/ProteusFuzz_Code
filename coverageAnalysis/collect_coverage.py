#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Simplified coverage collection script.
Uses an existing cov_synthesized_driver to generate the coverage report without recompiling.
"""

import os
import sys
import subprocess
import shutil
import time
from pathlib import Path
from typing import List, Tuple

# For Python 3.11+
try:
    import tomllib
# For Python < 3.11, requires `pip install toml`.
except ImportError:
    try:
        import toml as tomllib
    except ImportError:
        print("Error: please install the 'toml' package (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

def load_config(config_path: str = "config.toml") -> dict:
    """Load config from the specified TOML file path."""
    if not Path(config_path).is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(config_path, "rb") as f:
        return tomllib.load(f)

def run_command(cmd: List[str], cwd=None, timeout=None, env=None) -> Tuple[int, str]:
    """Run a command and return the exit code and output."""
    try:
        result = subprocess.run(
            cmd,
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

def find_config_file() -> str:
    """Find the config file."""
    config_paths = [
        "config.toml"
    ]

    for config_path in config_paths:
        if Path(config_path).exists():
            return config_path

    raise FileNotFoundError("config.toml not found")

def collect_coverage(chain_dir: str, driver_bin: str) -> Tuple[int, str]:
    """Collect coverage and generate an LCOV report."""
    chain_path = Path(chain_dir)

    cov_driver = chain_path / "cov_synthesized_driver"

    if not cov_driver.exists():
        return 1, f"Coverage driver does not exist: {cov_driver}"

    if not cov_driver.is_file():
        return 1, f"Coverage driver path is not a file: {cov_driver}"

    driver_path = cov_driver
    print(f"📊 Collecting coverage: {chain_dir}")
    print(f"   Coverage driver: {driver_path}")

    # Set output directory.
    output_dir = chain_path / "coverage_output"
    output_dir.mkdir(exist_ok=True)

    # Prefer AFL++ corpus, then configured seed paths.
    final_seed_path = None

    # 1. Prefer AFL++ corpus (AFL++ fuzzing output directory).
    aflpp_output = chain_path / "aflpp_output"
    if aflpp_output.exists():
        # Find AFL++ queue files.
        afl_queue = aflpp_output / "default" / "queue"
        if afl_queue.exists() and any(afl_queue.iterdir()):
            final_seed_path = str(afl_queue)
            print(f"   Using AFL++ generated corpus: {final_seed_path}")

    # 2. Fallback.
    if not final_seed_path:
        afl_crashes = aflpp_output / "default" / "crashes"
        if afl_crashes.exists() and any(afl_crashes.iterdir()):
            final_seed_path = str(afl_crashes)
            print(f"   Using AFL++ crash corpus: {final_seed_path}")

    # 3. Fallback again: use configured seed paths.
    if not final_seed_path:
        try:
            config = load_config(find_config_file())
            print(f"   Config file: {find_config_file()}")

            next_round = config.get("next_round", {})
            seed_test = next_round.get("seed_test", "")
            seed_path = next_round.get("seed_path", "")

            # Prefer seed_test.
            if seed_test and Path(seed_test).exists() and any(Path(seed_test).iterdir()):
                final_seed_path = seed_test
                print(f"   Using test seeds: {final_seed_path}")
            else:
                final_seed_path = seed_path
                print(f"   Using standard seeds: {final_seed_path}")

        except Exception as e:
            return 1, f"Failed to get seed path: {e}"

    if not final_seed_path or not Path(final_seed_path).exists():
        return 1, f"Seed directory does not exist or is empty: {final_seed_path}"

    # Collect seed files.
    try:
        seed_files = []
        for seed_file in Path(final_seed_path).glob("*"):
            if seed_file.is_file() and seed_file.stat().st_size > 0:
                seed_files.append(seed_file)

        if not seed_files:
            return 1, f"No valid files in seed directory: {final_seed_path}"

        print(f"   Found {len(seed_files)} seed files")

    except Exception as e:
        return 1, f"Failed to collect seed files: {e}"

    # Set environment variables.
    env = os.environ.copy()

    # Run seeds to collect coverage data.
    profraw_files = []
    processed_count = 0
    start_time = time.time()

    print("   🚀 Starting to run seed files...")

    # Dynamic batch size (10% of total seeds).
    batch_size = max(1, len(seed_files) // 10)
    total_batches = (len(seed_files) + batch_size - 1) // batch_size

    for batch_idx in range(total_batches):
        start_idx = batch_idx * batch_size
        end_idx = min(start_idx + batch_size, len(seed_files))
        batch_seeds = seed_files[start_idx:end_idx]

        print(f"   📦 Processing batch {batch_idx + 1}/{total_batches} ({len(batch_seeds)} seeds)")

        for seed_file in batch_seeds:

            # Set profraw file path.
            profraw_path = output_dir / f"coverage_{processed_count:06d}.profraw"

            # Run a single seed.
            env["LLVM_PROFILE_FILE"] = str(profraw_path)

            cmd = [str(driver_path), str(seed_file)]
            rc, output = run_command(cmd, timeout=60, env=env)

            if rc == 0 and profraw_path.exists() and profraw_path.stat().st_size > 0:
                profraw_files.append(profraw_path)

            processed_count += 1

            # Show progress every 50 seeds.
            if processed_count % 50 == 0:
                elapsed = time.time() - start_time
                print(f"      Processed {processed_count} seeds, elapsed {elapsed:.1f}s")


    if not profraw_files:
        return 1, "No valid profraw files were generated"

    print(f"   ✅ Generated {len(profraw_files)} profraw files")

    # Merge profdata.
    print("   🔗 Merging profdata...")
    profdata_path = output_dir / "coverage_total.profdata"

    merge_cmd = ["llvm-profdata", "merge", "-output", str(profdata_path)]
    merge_cmd.extend([str(f) for f in profraw_files])

    rc, output = run_command(merge_cmd, timeout=120)

    if rc != 0 or not profdata_path.exists():
        return 1, f"Failed to merge profdata: {output}"

    print(f"   ✅ profdata merge complete: {profdata_path}")

    # Generate LCOV report.
    print("   📋 Generating LCOV report...")
    lcov_path = output_dir / "coverage_total.info"

    lcov_cmd = [
        "llvm-cov", "export",
        "-format=lcov",
        "-show-branch-summary",
        "-show-region-summary",
        "-show-instantiation-summary",
        str(driver_path),
        "-instr-profile", str(profdata_path)
    ]

    rc, output = run_command(lcov_cmd, timeout=60)

    if rc != 0:
        return 1, f"Failed to generate LCOV report: {output}"

    # Write LCOV file.
    try:
        with open(lcov_path, "w") as f:
            f.write(output)
        print(f"   ✅ LCOV report generated: {lcov_path}")
    except Exception as e:
        return 1, f"Failed to write LCOV file: {e}"

    # Clean up temporary profraw files.
    try:
        for profraw_file in profraw_files:
            profraw_file.unlink(missing_ok=True)
        print("   🧹 Temporary profraw files cleaned up")
    except Exception as e:
        print(f"   ⚠ Error while cleaning profraw files: {e}")

    elapsed_total = time.time() - start_time
    success_msg = f"Coverage collection complete ({elapsed_total:.1f}s): {len(profraw_files)} seeds, report: {lcov_path}"
    print(f"✅ {success_msg}")

    return 0, success_msg

def main():
    """Main entry point."""
    if len(sys.argv) != 3:
        print("Usage: python3 collect_coverage.py <chain_dir> <driver_bin>")
        print("Example: python3 collect_coverage.py /path/to/chain0 /path/to/chain0/cov_synthesized_driver")
        sys.exit(1)

    chain_dir = sys.argv[1]
    driver_bin = sys.argv[2]

    try:
        rc, message = collect_coverage(chain_dir, driver_bin)

        if rc == 0:
            print(f"\n🎉 Success: {message}")
            sys.exit(0)
        else:
            print(f"\n❌ Failure: {message}")
            sys.exit(rc)

    except KeyboardInterrupt:
        print("\n⚠ Interrupted by user")
        sys.exit(130)
    except Exception as e:
        print(f"\n❌ Program error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
