#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import sys
import re
from pathlib import Path
from typing import Optional, Tuple

# For Python 3.11+
try:
    import tomllib
# For Python < 3.11, requires 'pip install toml'
except ImportError:
    try:
        import toml as tomllib
    except ImportError:
        print("Error: Please install the 'toml' library (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

"""
Script functionality:
Read seed files from single source directory (seed_seed) according to TOML config,
fix selectors, then copy to destination directory (seed_both).
Automatically get old_mod and new_mod from fuzz_driver directory.
"""

# ========================= 1. Config Loading =========================

def load_config(config_path: Path = Path("config.toml")) -> dict:
    """Load configuration from specified TOML file path."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(config_path, "rb") as f:
        return tomllib.load(f)

# ========================= 2. Auto-detect mod parameters =========================

def extract_project_base(seed_path: str) -> str:
    """
    Extract project base path from seed_path.
    Example: /root/cov_fuzz/database/libvpx/seed_seed -> /root/cov_fuzz/database/libvpx
    """
    path = Path(seed_path)
    # Remove the last part (usually 'seed_seed' or similar)
    return str(path.parent)

def count_build_scripts(fuzz_driver_dir: Path) -> int:
    """
    Count scripts in build_fuzz_driver_x format (x is integer)
    """
    pattern = re.compile(r'^build_fuzz_driver_(\d+)(?:\.sh)?$')
    count = 0
    
    if not fuzz_driver_dir.exists():
        return 0
    
    for item in fuzz_driver_dir.iterdir():
        if item.is_file():
            match = pattern.match(item.name)
            if match:
                count += 1
    
    return count

def count_driver_sources(fuzz_driver_dir: Path) -> int:
    """
    Count source files in fuzz_driver_y format (y is integer)
    Supports .c, .cpp, .cc extensions
    """
    pattern = re.compile(r'^fuzz_driver_(\d+)\.(c|cpp|cc)$')
    count = 0
    
    if not fuzz_driver_dir.exists():
        return 0
    
    for item in fuzz_driver_dir.iterdir():
        if item.is_file():
            match = pattern.match(item.name)
            if match:
                count += 1
    
    return count

def auto_detect_mods(seed_seed_path: str) -> Tuple[Optional[int], Optional[int]]:
    """
    Auto-detect old_mod and new_mod

    Returns:
        (old_mod, new_mod) or (None, None) if detection fails
    """
    try:
        # Extract project base path
        project_base = extract_project_base(seed_seed_path)

        # Construct fuzz_driver directory path
        fuzz_driver_dir = Path(project_base) / "latest" / "out" / "fuzz_driver"

        if not fuzz_driver_dir.exists():
            print(f"Warning: fuzz_driver directory does not exist: {fuzz_driver_dir}")
            return None, None

        # Count files
        old_mod = count_build_scripts(fuzz_driver_dir)
        new_mod = count_driver_sources(fuzz_driver_dir)
        
        print(f"Auto-detection:")
        print(f"   - fuzz_driver directory: {fuzz_driver_dir}")
        print(f"   - Detected build_fuzz_driver_x script count: {old_mod}")
        print(f"   - Detected fuzz_driver_y source file count: {new_mod}")
        
        if old_mod == 0 or new_mod == 0:
            print(f"Warning: Detected mod value is 0, fix function will not be enabled")
            return None, None

        return old_mod, new_mod

    except Exception as e:
        print(f"Warning: Auto-detect mod failed: {e}")
        return None, None

# ========================= 3. Helper and Core Logic Functions =========================

def le_bytes(value: int, k: int) -> bytes:
    return value.to_bytes(k, byteorder="little", signed=False)

def cost_bytes(original: bytes, candidate: bytes) -> int:
    k = max(len(original), len(candidate))
    cost = 0
    for i in range(k):
        ob = original[i] if i < len(original) else 0
        cb = candidate[i] if i < len(candidate) else 0
        cost += abs(ob - cb)
    return cost

def find_candidate_k(orig_head: bytes, target_driver: int, new_mod: int, k: int, max_search: Optional[int]=None):
    limit = 256 ** k
    best = None
    max_t = (limit - 1 - target_driver) // new_mod if new_mod != 0 else -1
    if max_t < 0: return None
    if max_search is not None: max_t = min(max_t, max_search)

    for t in range(0, max_t + 1):
        val = target_driver + t * new_mod
        if val >= limit: break
        b = le_bytes(val, k)
        c = cost_bytes(orig_head[:k], b)
        if best is None or c < best[2]:
            best = (val, b, c)
            if c == 0: break
    return best

def fix_selector_in_memory(data: bytes, old_mod: int, new_mod: int, max_bytes: int, max_search_per_k: int) -> Tuple[bytes, str, bool]:
    if not data:
        return data, "EMPTY", False

    # Case 1: old <= 255 and new <= 255 (Both fit in 1 byte)
    if old_mod <= 255 and new_mod <= 255:
        k = 1
        if len(data) < k:
            return data, f"NO_SOLUTION (not enough data for {k}-byte selector)", False
        orig_head = data[:k]
        orig_byte = data[0]
        old_driver = orig_byte % old_mod
        
        best = find_candidate_k(orig_head, old_driver, new_mod, k, max_search=max_search_per_k)
        if best is None:
            return data, "NO_SOLUTION", False
        
        val, bts, cost = best
        new_data = bts + data[k:]
        
        if new_data == data:
            return data, f"FIXED (no change needed, k={k}, driver={old_driver})", True
        
        msg = f"FIXED k=1: 0x{orig_byte:02X} -> 0x{bts[0]:02X} (driver={old_driver})"
        return new_data, msg, True

    # Case 2: old <= 255 and new > 255 (new requires 2 bytes)
    elif old_mod <= 255 and new_mod > 255:
        k = 2
        if not data:
             return data, "NO_SOLUTION (not enough data)", False
        orig_byte = data[0]
        old_driver = orig_byte % old_mod
        
        # For cost calculation, we compare against a prepended null byte.
        orig_head_for_cost = b'\x00' + data[:1]
        
        best = find_candidate_k(orig_head_for_cost, old_driver, new_mod, k, max_search=max_search_per_k)
        if best is None:
            return data, "NO_SOLUTION", False
            
        val, bts, cost = best
        # Replace the original first byte with the new two bytes.
        new_data = bts + data[1:]
        
        if new_data == data:
             return data, f"FIXED (no change needed, k={k}, driver={old_driver})", True
        
        msg = f"FIXED 1->2 bytes: prepended byte, head is now {bts.hex()} (driver={old_driver})"
        return new_data, msg, True

    # Case 3: old > 255 and new > 255 (Both require 2 bytes)
    elif old_mod > 255 and new_mod > 255:
        k = 2
        if len(data) < k:
            return data, f"NO_SOLUTION (not enough data for {k}-byte selector)", False
        orig_head = data[:k]
        old_driver = int.from_bytes(orig_head, 'little') % old_mod
        
        best = find_candidate_k(orig_head, old_driver, new_mod, k, max_search=max_search_per_k)
        if best is None:
            return data, "NO_SOLUTION", False
            
        val, bts, cost = best
        new_data = bts + data[k:]
        
        if new_data == data:
            return data, f"FIXED (no change needed, k={k}, driver={old_driver})", True
            
        msg = f"FIXED k=2: {orig_head.hex()} -> {bts.hex()} (driver={old_driver})"
        return new_data, msg, True

    # If no rule matches (e.g., old > 255, new <= 255), do not modify.
    return data, "NO_MATCHING_RULE", False

def iter_files(path: Path, recursive: bool):
    if path.is_file(): yield path
    elif path.is_dir():
        glob_pattern = "**/*" if recursive else "*"
        for p in path.glob(glob_pattern):
            if p.is_file(): yield p

# ========================= 4. Main Execution Entry =========================

def main():
    parser = argparse.ArgumentParser(
        description="Read seeds from seed_seed directory, fix, and save to seed_both directory.\n"
                    "Automatically detects old_mod and new_mod from fuzz_driver directory.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    # --- Argument Definitions ---
    parser.add_argument("--config", type=Path, default=Path("config.toml"), help="Config file path (default: config.toml)")
    parser.add_argument("--old-mod", type=int, help="(Optional) Number of old drivers, used to enable fix function\nIf not specified, will auto-detect")
    parser.add_argument("--new-mod", type=int, help="(Optional) Number of new drivers, used to enable fix function\nIf not specified, will auto-detect")
    parser.add_argument("--no-fix", action="store_true", help="Disable automatic fix function (copy only)")
    parser.add_argument("--max-bytes", type=int, default=2, help="Max selector bytes to try when fixing (1-4)")
    parser.add_argument("--recursive", "-r", action="store_true", help="Recursively process subdirectories in source directory")
    parser.add_argument("--dry-run", action="store_true", help="Show planned changes without actually writing any files")
    parser.add_argument("--yes", "-y", action="store_true", help="Skip confirmation prompt before operation")
    args = parser.parse_args()

    try:
        # --- 1. Load Config ---
        config = load_config(args.config)
        print("Config file loaded successfully.")

        # --- 2. Get paths from config ---
        source_dir_path = Path(config['next_round']['seed_seed'])
        dest_dir_path = Path(config['next_round']['seed_both'])
        
        # --- 3. Auto-detect or use manually specified mod parameters ---
        old_mod = args.old_mod
        new_mod = args.new_mod
        
        # Parameter validation
        if (old_mod is None) != (new_mod is None):
            raise ValueError("--old-mod and --new-mod must be provided together or omitted together.")

        # If not specified and fix not disabled, auto-detect
        if old_mod is None and new_mod is None and not args.no_fix:
            old_mod, new_mod = auto_detect_mods(str(source_dir_path))
        
        fixing_enabled = (old_mod is not None and new_mod is not None and 
                         old_mod > 0 and new_mod > 0 and not args.no_fix)
        
        if fixing_enabled and (new_mod <= 0 or old_mod <= 0):
            raise ValueError("--old-mod and --new-mod must be positive integers.")
        if not (1 <= args.max_bytes <= 4):
            raise ValueError("--max-bytes must be between 1 and 4.")

        # --- 4. File Collection ---
        if not source_dir_path.exists():
            print(f"Error: Source path '{source_dir_path}' does not exist, exiting.")
            sys.exit(1)
        source_files = list(iter_files(source_dir_path, args.recursive))

        if not source_files:
            print("No source files found, exiting.")
            return

        # --- 5. Confirmation ---
        print(f"\nFound {len(source_files)} files.")
        print(f"Source directory:   {source_dir_path}")
        print(f"Destination directory: {dest_dir_path}")
        if fixing_enabled:
            print(f"Fix mode enabled: old_mod={old_mod}, new_mod={new_mod}, max_bytes={args.max_bytes}")
        else:
            reason = "disabled via --no-fix" if args.no_fix else "no valid mod parameters detected"
            print(f"Fix mode not enabled ({reason}), only copy and rename.")

        if args.dry_run:
            print("DRY RUN mode (will not write any files).")
        elif not args.yes:
            ans = input("\nContinue with operation? (y/N): ").strip().lower()
            if ans not in ("y", "yes"):
                print("Operation cancelled.")
                return

        # --- 6. Create Destination Directory ---
        if not args.dry_run:
            dest_dir_path.mkdir(parents=True, exist_ok=True)

        # --- 7. Main Loop: Process Files ---
        copied, fixed, failed_fix, errors = 0, 0, 0, 0
        for i, src_path in enumerate(source_files):
            try:
                original_data = src_path.read_bytes()
                final_data = original_data
                status_msg, is_fixed = "COPIED", False

                if fixing_enabled:
                    modified_data, fix_msg, success = fix_selector_in_memory(
                        original_data, old_mod, new_mod, args.max_bytes, 100000)
                    if success:
                        final_data, status_msg, is_fixed = modified_data, fix_msg, True
                    else:
                        status_msg = f"COPIED (fix failed: {fix_msg})"
                
                new_name = f"{i}_{src_path.name}"
                dest_file = dest_dir_path / new_name

                log_prefix = "DRY-RUN" if args.dry_run else "OK"
                print(f"[{log_prefix}] {src_path} -> {dest_file}: {status_msg}")

                if not args.dry_run:
                    dest_file.write_bytes(final_data)

                copied += 1
                if fixing_enabled:
                    if is_fixed: fixed += 1
                    else: failed_fix += 1
            except Exception as e:
                print(f"[ERROR] Error processing {src_path}: {e}")
                errors += 1

        # --- 8. Print Summary ---
        print("\n--- Operation Complete ---")
        print(f"Processed (copied) files: {copied}")
        if fixing_enabled:
            print(f"  - Successfully fixed: {fixed}")
            print(f"  - Fix failed (no solution): {failed_fix}")
        print(f"Errors: {errors}")

    except (FileNotFoundError, KeyError, ValueError) as e:
        print(f"\nError: {e}", file=sys.stderr)
        print("   Please check if config.toml exists, content is correct, and command line arguments are valid.", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\nError: Unknown error during processing: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()