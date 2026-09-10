#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import shutil
import sys
import random
from pathlib import Path

# Compatible TOML library import for different Python versions
try:
    import tomllib  # Python 3.11+
except ImportError:
    try:
        import toml as tomllib  # Python < 3.11, requires 'pip install toml'
    except ImportError:
        print("Error: Please install the 'toml' library (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

CONFIG_FILE = "config.toml"
DESTINATION_KEY = "seed_seed"
SOURCE_LIST_KEY = "seed_dirs"
SOURCE_SINGLE_KEY = "new_seeds_dir"

def main():
    """
    Main function: collect, rename, and copy seed files.
    """
    print(f"--- Starting seed collection script ---")

    # 1. Load configuration file
    try:
        print(f"Loading config file: {CONFIG_FILE}...")
        with open(CONFIG_FILE, "rb") as f:
            config = tomllib.load(f)

        # 2. Extract source and destination directories
        source_path = config['next_round']['seed_path']
        new_seeds_dir = config['next_round']['new_seeds_dir']
        source_dirs = [source_path, new_seeds_dir]
        dest_dir = config['next_round'][DESTINATION_KEY]

    except FileNotFoundError:
        print(f"❌ Error: Config file '{CONFIG_FILE}' not found. Please ensure the script and config file are in the same directory.", file=sys.stderr)
        sys.exit(1)
    except KeyError as e:
        print(f"❌ Error: Missing required key in config file: {e}.", file=sys.stderr)
        sys.exit(1)

    print(f"Config file loaded successfully.")
    print(f"   - Destination directory: {dest_dir}")
    print(f"   - Will collect seeds from {len(source_dirs)} source directories.")

    # 3. Ensure destination directory exists
    os.makedirs(dest_dir, exist_ok=True)

    # 4. Collect all file paths from source directories
    seed_files_to_copy = []
    print("\nScanning source directories...")
    for source_dir in source_dirs:
        if not os.path.isdir(source_dir):
            print(f"Warning: Source directory '{source_dir}' does not exist or is not a directory, skipping.")
            continue

        print(f"   - Scanning: {source_dir}")
        for filename in os.listdir(source_dir):
            full_path = os.path.join(source_dir, filename)
            # Ensure it's a file, not a subdirectory
            if os.path.isfile(full_path):
                seed_files_to_copy.append(full_path)

    # 4.1 Extra: randomly sample 15% from new_seeds_dir/error/
    error_dir = os.path.join(new_seeds_dir, "error")
    extra_from_error = []
    if os.path.isdir(error_dir):
        print(f"   - Found error directory, preparing random sampling: {error_dir}")
        error_candidates = []
        for filename in os.listdir(error_dir):
            if filename == "error_list.txt":
                continue
            full_path = os.path.join(error_dir, filename)
            if os.path.isfile(full_path):
                error_candidates.append(full_path)

        total_err = len(error_candidates)
        if total_err > 0:
            # Sampling ratio 15%, at least 1
            k = int(round(total_err * 0.15))
            if k < 1:
                k = 1
            if k > total_err:
                k = total_err
            extra_from_error = random.sample(error_candidates, k)
            print(f"   - Error directory candidates: {total_err}; randomly sampled: {k}.")
            seed_files_to_copy.extend(extra_from_error)
        else:
            print(f"   - No samplable files in error directory (only error_list.txt or empty).")
    else:
        print(f"   - Error directory not found: {error_dir} (skipping random sampling)")

    if not seed_files_to_copy:
        print("\nNo seed files found in any source directory. Script completed.")
        sys.exit(0)

    print(f"Scan complete, found {len(seed_files_to_copy)} seed files to copy.")

    # 5. Copy and rename files
    print("\nCopying and renaming files...")
    file_counter = 0
    for src_path in seed_files_to_copy:
        try:
            original_filename = os.path.basename(src_path)
            # Construct new filename, format: number_old_filename
            new_filename = f"{file_counter}_{original_filename}"
            dest_path = os.path.join(dest_dir, new_filename)

            shutil.copy(src_path, dest_path)
            print(f"   - Copy: {original_filename} -> {new_filename}")

            file_counter += 1
        except Exception as e:
            print(f"❌ Error copying file '{src_path}': {e}", file=sys.stderr)

    print("\n--- Task Complete ---")
    print(f"Successfully copied and renamed {file_counter} seed files to '{dest_dir}'.")


if __name__ == "__main__":
    main()
