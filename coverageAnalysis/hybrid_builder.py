#!/usr/bin/env python3
# ==============================================================================
# hybrid_builder.py
#
# Read paths from TOML config and build a hybrid corpus in parallel.
#
# ==============================================================================

import os
import sys
import shutil
import argparse
import subprocess
import multiprocessing
import tempfile
import random
from glob import glob


# Try to import the toml library
try:
    import toml
except ImportError:
    print("Error: 'toml' library is not installed. Please run 'pip install toml'.", file=sys.stderr)
    sys.exit(1)

# --- Configuration ---
CONFIG_FILE = "config.toml"
DEFAULT_PERCENT = 10
TEST_PERCENT = 20  # seed_test always uses 20% sampling

def main():
    """Main function coordinating the hybrid corpus build."""
    parser = argparse.ArgumentParser(
        description="Build a hybrid corpus using parallel afl-cmin and random sampling.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    parser.add_argument(
        "percentage",
        type=int,
        nargs="?",
        default=DEFAULT_PERCENT,
        help="Percentage of random sampling from the raw corpus (for seed_path)."
    )
    args = parser.parse_args()
    percent = args.percentage

    # --- 1. Read and validate configuration ---
    print("=== Hybrid Corpus Builder ===")

    if not os.path.isfile(CONFIG_FILE):
        print(f"❌ Error: config file '{CONFIG_FILE}' not found.", file=sys.stderr)
        sys.exit(1)

    print(f"📖 Config file: {CONFIG_FILE}")

    try:
        config = toml.load(CONFIG_FILE)
        # Read paths from the configuration file
        cov_driver = config['inputs']['aflpp_driver']
        seed_dirs = config['fuzzing_artifacts']['seed_dirs']
        hybrid_dir = config['next_round']['seed_path']
        seed_test_dir = config['next_round']['seed_test']
        fuzz_driver_dir = config['fuzzing_artifacts']['fuzz_driver_dir']

    except KeyError as e:
        print(f"❌ Error: missing key {e} in config file '{CONFIG_FILE}'. Please check the config.", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"❌ Error: failed to parse '{CONFIG_FILE}': {e}", file=sys.stderr)
        sys.exit(1)

    try:
        cpu_count = int(os.environ.get('AFL_CMIN_CPU_COUNT', multiprocessing.cpu_count()))
    except (ValueError, TypeError):
        print("⚠️ Warning: unable to determine CPU core count, defaulting to 1 core.", file=sys.stderr)
        cpu_count = 1

    print(f"🚀 Parallel cores: {cpu_count}")
    print(f"👉 seed_path sampling percentage: {percent}%")
    print(f"👉 seed_test sampling percentage: {TEST_PERCENT}%")
    
    if not os.path.isfile(cov_driver) or not os.access(cov_driver, os.X_OK):
        print(f"❌ Error: 'cov_driver' does not point to an executable file: {cov_driver}", file=sys.stderr)
        sys.exit(1)
        
    print(f"🎯 Fuzz target (cov_driver): {cov_driver}")
    print(f"📂 Main output directory (seed_path): {hybrid_dir}")
    print(f"📂 Test output directory (seed_test): {seed_test_dir}")
    print("")

    # Count drivers to decide how many selector bytes to trim
    try:
        build_scripts = glob(os.path.join(fuzz_driver_dir, "build_fuzz_driver_*.sh"))
        num_drivers = len(build_scripts)
    except Exception:
        num_drivers = 0

    if num_drivers <= 0:
        sel_bytes = 0
    elif num_drivers <= 256:
        sel_bytes = 1
    else:
        sel_bytes = 2

    print(f"🧭 Driver count: {num_drivers}, seed_test will trim the first {sel_bytes} selector bytes")


    # Use temporary directories; they are cleaned up on exit
    with tempfile.TemporaryDirectory() as raw_aggregated_dir, \
         tempfile.TemporaryDirectory() as cmin_parallel_dir, \
         tempfile.TemporaryDirectory() as cmin_result_backup:

        # --- 2. Aggregate all raw seeds ---
        print(f"📥 Aggregating raw seeds from {len(seed_dirs)} directories...")
        for s_dir in seed_dirs:
            if os.path.isdir(s_dir):
                print(f"   - Copied from: {s_dir}")
                shutil.copytree(s_dir, raw_aggregated_dir, dirs_exist_ok=True)
            else:
                print(f"   - ⚠️ Warning: directory '{s_dir}' not found, skipped.")

        all_raw_files = [
            os.path.join(raw_aggregated_dir, f) 
            for f in os.listdir(raw_aggregated_dir) 
            if os.path.isfile(os.path.join(raw_aggregated_dir, f))
        ]
        raw_total = len(all_raw_files)

        if raw_total == 0:
            print("❌ Error: no seed files collected. Check the 'seed_dirs' config.", file=sys.stderr)
            sys.exit(1)
        
        print(f"   -> Aggregated {raw_total} raw seeds in total.")
        print("")

        # Clean and recreate output directories
        for dir_path in [hybrid_dir, seed_test_dir]:
            if os.path.exists(dir_path):
                shutil.rmtree(dir_path)
            os.makedirs(dir_path)

        # --- 3. Run afl-cmin in parallel ---
        print(f"🚀 Preparing to run cmin in parallel with {cpu_count} cores...")
        
        # 3a. Create subdirectories
        print(f"   - Splitting the corpus into {cpu_count} tasks...")
        input_subdirs = [os.path.join(cmin_parallel_dir, "inputs", str(i)) for i in range(cpu_count)]
        output_subdirs = [os.path.join(cmin_parallel_dir, "outputs", str(i)) for i in range(cpu_count)]
        for d in input_subdirs + output_subdirs:
            os.makedirs(d, exist_ok=True)
            
        # 3b. Distribute seeds to subdirectories
        for i, filepath in enumerate(all_raw_files):
            dest_dir = input_subdirs[i % cpu_count]
            shutil.copy(filepath, os.path.join(dest_dir, os.path.basename(filepath)))
            
        # 3c. Launch cmin processes in the background
        print(f"   - Launching {cpu_count} cmin processes in the background...")
        processes = []
        for i in range(cpu_count):
            in_dir, out_dir = input_subdirs[i], output_subdirs[i]
            
            if not os.listdir(in_dir): 
                continue

            command = ['afl-cmin', '-i', in_dir, '-o', out_dir, '--', cov_driver, '@@']
            proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(proc)
            
        # 3d. Wait for all processes to finish
        print("⏳ Waiting for all cmin tasks to complete... (this may take a while)")
        for proc in processes:
            proc.wait()
        print("   -> All cmin tasks completed.")

        # 3e. Merge results into a temporary directory
        print("🤝 Merging all minimized corpora...")
        temp_cmin_dir = os.path.join(cmin_result_backup, "parallel_cmin")
        os.makedirs(temp_cmin_dir)
        for out_dir in output_subdirs:
            if os.path.isdir(out_dir):
                shutil.copytree(out_dir, temp_cmin_dir, dirs_exist_ok=True, copy_function=shutil.copy)
        
        parallel_cmin_count = len(os.listdir(temp_cmin_dir))
        print(f"   -> Parallel cmin completed, produced {parallel_cmin_count} minimized seeds.")
        print("")

        # 3f. Run a global cmin
        print("🧹 Running a global cmin on the merged corpus...")
        global_cmin_dir = os.path.join(cmin_result_backup, "global_cmin")
        os.makedirs(global_cmin_dir)
        
        command = ['afl-cmin', '-i', temp_cmin_dir, '-o', global_cmin_dir, '--', cov_driver, '@@']
        subprocess.run(command, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        # Select final cmin result
        final_cmin_dir = global_cmin_dir if os.listdir(global_cmin_dir) else temp_cmin_dir
        cmin_files = [os.path.join(final_cmin_dir, f) for f in os.listdir(final_cmin_dir)]
        cmin_count = len(cmin_files)
        
        print(f"   -> Final cmin result: {cmin_count} minimized seeds.")
        print("")
        
        # --- 4. Generate seed_path (cmin + percent% sampling) ---
        print(f"📁 Generating seed_path directory (cmin + {percent}% sampling)...")
        
        # Copy all cmin results
        for f_path in cmin_files:
            shutil.copy2(f_path, os.path.join(hybrid_dir, os.path.basename(f_path)))
        
        # Add percent% random sampling
        sample_num_hybrid = (raw_total * percent) // 100
        if raw_total > 0 and sample_num_hybrid == 0:
            sample_num_hybrid = 1
        
        sampled_files_hybrid = random.sample(all_raw_files, k=min(sample_num_hybrid, raw_total))
        for f_path in sampled_files_hybrid:
            dest_path = os.path.join(hybrid_dir, os.path.basename(f_path))
            if not os.path.exists(dest_path):
                shutil.copy2(f_path, dest_path)
        
        hybrid_count = len(os.listdir(hybrid_dir))
        print(f"   -> seed_path complete: {hybrid_count} seeds ({cmin_count} cmin + {sample_num_hybrid} sampled)")
        
        # --- 5. Generate seed_test (cmin + 20% sampling) ---
        print(f"📁 Generating seed_test directory (cmin + {TEST_PERCENT}% sampling)...")
        
        # Copy all cmin results
        for f_path in cmin_files:
            shutil.copy2(f_path, os.path.join(seed_test_dir, os.path.basename(f_path)))
        
        # Add 20% random sampling
        sample_num_test = (raw_total * TEST_PERCENT) // 100
        if raw_total > 0 and sample_num_test == 0:
            sample_num_test = 1

        sample_num_test = max(100,sample_num_test)
        
        sampled_files_test = random.sample(all_raw_files, k=min(sample_num_test, raw_total))
        for f_path in sampled_files_test:
            dest_path = os.path.join(seed_test_dir, os.path.basename(f_path))
            if not os.path.exists(dest_path):
                shutil.copy2(f_path, dest_path)
        
        # In-place trim for seed_test: remove the first sel_bytes selector bytes
        if sel_bytes > 0:
            print(f"✂️  Trimming the first {sel_bytes} selector bytes from seed_test seeds...")
            trimmed = 0
            for fname in os.listdir(seed_test_dir):
                fpath = os.path.join(seed_test_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                try:
                    with open(fpath, "rb") as f:
                        data = f.read()
                    if len(data) > sel_bytes:
                        with open(fpath, "wb") as f:
                            f.write(data[sel_bytes:])
                        trimmed += 1
                    # Skip if too short
                except Exception as e:
                    print(f"   - ⚠️ Trim failed: {fname} ({e})")
            print(f"   -> Trimmed {trimmed} files.")

        test_count = len(os.listdir(seed_test_dir))
        print(f"   -> seed_test complete: {test_count} seeds ({cmin_count} cmin + {sample_num_test} sampled)")
        print("")
        
        # --- 6. Final report ---
        print("✅ Build completed!")
        print("")
        print(f"📊 seed_path ({hybrid_dir}):")
        print(f"   - From cmin: {cmin_count}")
        print(f"   - Random samples: {sample_num_hybrid} ({percent}%)")
        print(f"   - Total: {hybrid_count}")
        print("")
        print(f"📊 seed_test ({seed_test_dir}):")
        print(f"   - From cmin: {cmin_count}")
        print(f"   - Random samples: {sample_num_test} ({TEST_PERCENT}%)")
        print(f"   - Total: {test_count}")
        print("")
        print("(Note: cmin and sampled sets may overlap)")


if __name__ == "__main__":
    main()
