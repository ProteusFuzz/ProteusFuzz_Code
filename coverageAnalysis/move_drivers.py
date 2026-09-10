#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import sys
import shutil
import re
from pathlib import Path

# For Python 3.11+
try:
    import tomllib
# For Python < 3.11, requires 'pip install toml'
except ImportError:
    try:
        import toml as tomllib
    except ImportError:
        print("Please install toml: pip install toml", file=sys.stderr)
        sys.exit(1)


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Copy drivers to target directory and rename sequentially based on coverage_list. "
            "Automatically continues numbering (finds max x of fuzz_driver_<x>, starts from x+1)."
        )
    )
    parser.add_argument(
        "--config", "-c", default="config.toml",
        help="Config file path (default: config.toml)"
    )
    parser.add_argument(
        "--start-num", "-s", type=int, default=0,
        help="Starting number when target directory doesn't exist or has no fuzz_driver_* (default: 0)"
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Dry run: only print what will be done, don't actually copy files"
    )
    return parser.parse_args()


def load_config(path: Path) -> dict:
    with path.open("rb") as f:
        return tomllib.load(f)


def ensure_dir(p: Path):
    if not p.exists():
        p.mkdir(parents=True, exist_ok=True)


def copy_one(src: Path, dest: Path, dry_run: bool) -> bool:
    if dry_run:
        print(f"[DRY-RUN] Copy: {src} → {dest}")
        return src.is_file()
    else:
        if not src.is_file():
            print(f"Warning: Source file doesn't exist, skipping: {src}")
            return False
        ensure_dir(dest.parent)
        shutil.copy2(src, dest)
        print(f"Copied: {src} → {dest}")
        return True


def detect_next_number(dest_dir: Path, fallback: int) -> int:
    """
    Find files matching fuzz_driver_<num>.* in target directory, take max <num>, return <num>+1.
    If no matching files found, return fallback.
    """
    if not dest_dir.exists():
        return fallback

    pat = re.compile(r"^fuzz_driver_(\d+)\b")
    max_num = None
    for p in dest_dir.iterdir():
        if not p.is_file():
            continue
        m = pat.match(p.name)
        if not m:
            continue
        try:
            n = int(m.group(1))
        except ValueError:
            continue
        if (max_num is None) or (n > max_num):
            max_num = n

    if max_num is None:
        return fallback
    return max_num + 1


def main():
    args = parse_args()

    try:
        # --- 1. Read configuration ---
        cfg_path = Path(args.config)
        if not cfg_path.is_file():
            raise FileNotFoundError(f"Config file does not exist: {cfg_path}")
        config = load_config(cfg_path)

        # --- 2. Build paths ---
        base_dir = Path(config['next_round']['new_driver_base_dir'])
        list_file_path = base_dir / "coverage_list"
        dest_dir_path = Path(config['fuzzing_artifacts']['fuzz_driver_dir'])

        ensure_dir(dest_dir_path)  # Ensure destination directory exists for scanning existing numbers
        # Auto-continue numbering: scan existing fuzz_driver_*, start from max number +1; if none, use --start-num
        start_num = detect_next_number(dest_dir_path, args.start_num)

        print("Configuration:")
        print(f"  - List file coverage_list: {list_file_path}")
        print(f"  - Target directory       : {dest_dir_path}")
        print(f"  - Auto start number      : {start_num} (can specify with --start-num)")
        print(f"  - Dry run                : {args.dry_run}")

        # --- 3. Pre-check ---
        if not list_file_path.is_file():
            raise FileNotFoundError(f"Path list file not found → {list_file_path}")

        # --- 4. Read and deduplicate coverage_list ---
        # First scan coverage_list, remove completely identical entry lines
        seen_lines = set()
        unique_lines = []
        duplicate_count = 0

        with list_file_path.open("r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue

                if line in seen_lines:
                    duplicate_count += 1
                else:
                    seen_lines.add(line)
                    unique_lines.append(line)

        if duplicate_count > 0:
            print(f"Detected {duplicate_count} duplicate lines, deduplicating")
            # Write deduplicated coverage_list (overwrite original file)
            if not args.dry_run:
                with list_file_path.open("w", encoding="utf-8") as f:
                    for line in unique_lines:
                        f.write(line + "\n")
                print(f"coverage_list updated, duplicate lines removed")
            else:
                print(f"[DRY-RUN] Will write {len(unique_lines)} unique lines to coverage_list")

        # --- 5. Process coverage_list ---
        processed_count = 0   # For numbering offset: fuzz_driver_{start_num + processed_count}.*
        copied_count = 0

        for line in unique_lines:
            src_path = Path(line)
            ext = src_path.suffix or ".c"
            num = start_num + processed_count
            dest_file = dest_dir_path / f"fuzz_driver_{num}{ext}"

            ok = copy_one(src_path, dest_file, args.dry_run)
            if ok:
                copied_count += 1
            processed_count += 1

        # --- 6. Summary ---
        print(f"\nDone! Copied {copied_count} files to {dest_dir_path}")

    except FileNotFoundError as e:
        print(f"\nError: File or directory not found.")
        print(f"   Details: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyError as e:
        print(f"\nError: Missing required key in config.toml.")
        print(f"   Missing key: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\nError: Unknown error during processing: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()