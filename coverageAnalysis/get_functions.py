#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any, Union

# For Python 3.11+
try:
    import tomllib
# For Python < 3.11, requires 'pip install toml'
except ImportError:
    try:
        import toml as tomllib
    except ImportError:
        print("Error: please install the 'toml' library (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

def parse_loc_range(loc_range: str, pattern: re.Pattern) -> Optional[Tuple[int, int]]:
    """
    Parse a locRange string with the given regex to extract function start/end lines.

    Args:
        loc_range: Input locRange string.
        pattern: Compiled regex pattern for line extraction.

    Returns:
        Returns (start_line, end_line) on success, otherwise None.
    """
    match = pattern.match(loc_range.strip())
    if not match:
        return None
    try:
        start_line = int(match.group(1))
        end_line = int(match.group(2))
        return (start_line, end_line) if start_line <= end_line else (end_line, start_line)
    except (ValueError, IndexError):
        return None

def process_meta_for_multiple_files(input_path: Path, output_path: Path, target_files: List[str]) -> bool:
    """
    Process the input meta.json, filter functions per target file, and aggregate results to a JSON file.
    The output JSON uses file paths as keys and function lists as values.

    Args:
        input_path: Input meta.json path.
        output_path: Output JSON path.
        target_files: Target source file paths containing functions to filter.

    Returns:
        Returns True on success, False on failure.
    """
    # --- 1. Load input JSON ---
    try:
        with open(input_path, "r", encoding="utf-8") as f:
            input_data = json.load(f)
    except FileNotFoundError:
        print(f"❌ Error: input file not found -> {input_path}", file=sys.stderr)
        return False
    except json.JSONDecodeError as e:
        print(f"❌ Error: invalid input JSON -> {e}", file=sys.stderr)
        return False

    functions_data = input_data.get("functions")
    if not isinstance(functions_data, dict):
        print("❌ Error: no valid 'functions' dict found in input JSON.", file=sys.stderr)
        return False

    # --- 2. Process functions for each target file ---
    final_output_data: Dict[str, List[Dict[str, Any]]] = {}
    total_functions_count = 0

    for target_file_path in target_files:
        print(f"\n📄 Processing target file: {target_file_path}")
        
        # --- 2a. Build regex dynamically ---
        try:
            target_filename = os.path.basename(target_file_path)
            if not target_filename:
                raise ValueError("Invalid target file path; cannot extract filename.")
            escaped_filename = re.escape(target_filename)
            locrange_pattern = re.compile(
                fr"^.+/{escaped_filename}:(\d+):\d+\s*->\s*.+/{escaped_filename}:(\d+):\d+$"
            )
        except Exception as e:
            print(f"❌ Error: failed to build regex for file '{target_file_path}' -> {e}", file=sys.stderr)
            continue  # Skip this file and continue

        # --- 2b. Filter target functions ---
        function_list: List[Dict[str, Any]] = []
        for block_key, block_info in functions_data.items():
            if not all(field in block_info for field in ["locRange", "name"]):
                continue

            loc_range = block_info["locRange"]
            if target_file_path not in loc_range:
                continue

            line_range = parse_loc_range(loc_range, locrange_pattern)
            if not line_range:
                continue

            start_line, end_line = line_range
            function_list.append({
                "name": block_info["name"].split("::")[-1],
                "start_line": start_line,
                "end_line": end_line
            })

        # --- 2c. Sort and build output for this file ---
        function_list_sorted = sorted(function_list, key=lambda x: x["start_line"])
        
        file_specific_output = [
            {
                "name": func["name"],
                "line_range": [func["start_line"], func["end_line"]]
            }
            for func in function_list_sorted
        ]
        
        # --- 2d. Store results in final dict ---
        final_output_data[target_file_path] = file_specific_output
        print(f"📊 Stats: found and sorted {len(file_specific_output)} functions.")
        total_functions_count += len(file_specific_output)

    # --- 3. Save aggregated output file ---
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(final_output_data, f, indent=4, ensure_ascii=False)
    except IOError as e:
        print(f"❌ Error: failed to save output file -> {e}", file=sys.stderr)
        return False
        
    print(f"\n✅ Done! Output file saved to → {output_path}")
    print(f"📈 Summary: processed {len(target_files)} files, extracted {total_functions_count} functions total.")
    return True

def load_config(config_path="config.toml") -> Dict[str, Any]:
    """Load and return the TOML config dict."""
    with open(config_path, "rb") as f:
        return tomllib.load(f)

def main():
    """
    Main function: load config, run analysis, write results.
    """
    # --- 1. Load TOML config ---
    try:
        config = load_config("config.toml")
    except FileNotFoundError:
        print("❌ Error: config file 'config.toml' not found.", file=sys.stderr)
        sys.exit(1)

    # --- 2. Get paths from config ---
    try:
        meta_json_path = Path(config['inputs']['meta_json'])
        target_files_config = config['file_mappings']['target_source_file']
        output_dir = Path(config['general']['output_dir'])
        output_json_path = output_dir / "functions.json"
    except KeyError as e:
        print(f"❌ Error: missing required key in config file 'config.toml' -> {e}", file=sys.stderr)
        sys.exit(1)

    # --- 3. Normalize target_source_file to a list ---
    # Support both the legacy single-string format and the new list format
    if isinstance(target_files_config, str):
        target_files = [target_files_config]
    elif isinstance(target_files_config, list):
        target_files = target_files_config
    else:
        print("❌ Error: unrecognized 'target_source_file' format. Must be a string or list of strings.", file=sys.stderr)
        sys.exit(1)
        
    # --- 4. Execute core logic ---
    print(f"Reading meta.json: {meta_json_path}")
    print(f"Number of target source files: {len(target_files)}")
    
    success = process_meta_for_multiple_files(meta_json_path, output_json_path, target_files)
    
    if not success:
        print("\n❌ Operation failed.", file=sys.stderr)
        sys.exit(1)
    
    print("\n✅ Operation succeeded!")


if __name__ == "__main__":
    main()
