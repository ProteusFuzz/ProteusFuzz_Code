#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import sys
from pathlib import Path
from typing import Dict, List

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

"""
Script purpose:
Analyze the mapping between functions and fuzz driver files based on TOML config.
1. Extract detailed locations of API functions and call-chain functions from enriched_blocks_details.json.
2. In the fuzz driver harness directory, match header comments to identify which driver tests which function.
3. Output a JSON file mapping function -> [driver file list].
"""

# ========================= 1. Config Loading =========================

def load_config(config_path: Path = Path("config.toml")) -> dict:
    """Load config from a TOML file path."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(config_path, "rb") as f:
        return tomllib.load(f)

# ========================= 2. Core Logic Functions =========================

def extract_target_functions(json_data: List[Dict]) -> List[Dict]:
    """
    Extract all functions to be located from input JSON data.
    Use "function@filename:line:col" as the unique identifier for deduplication.
    """
    function_info = []

    for item in json_data:
        # 1. Handle main functions where is_api is true
        if item.get("is_api"):
            func_name = item.get("function")
            location = item.get("location", "")
            if func_name and location and ":" in location:
                try:
                    file_part, line, col = location.rsplit(":", 2)
                    filename = Path(file_part).name
                    tag = f"{filename}:{line}:{col}"
                    function_info.append({
                        "function_name": func_name, "location_tag": tag,
                        "unique_id": f"{func_name}@{tag}", "matched_fuzz_drivers": []
                    })
                except ValueError:
                    print(f"⚠️  Failed to parse location for API function '{func_name}' (invalid format): '{location}'")

        # 2. Handle upstream calling functions in calling_functions_details
        for detail in item.get("calling_functions_details", []):
            func_name = detail.get("function")
            location = detail.get("location", "")
            if func_name and location and ":" in location:
                try:
                    file_part, line, col = location.rsplit(":", 2)
                    filename = Path(file_part).name
                    tag = f"{filename}:{line}:{col}"
                    function_info.append({
                        "function_name": func_name, "location_tag": tag,
                        "unique_id": f"{func_name}@{tag}", "matched_fuzz_drivers": []
                    })
                except ValueError:
                    print(f"⚠️  Failed to parse location for call-chain function '{func_name}' (invalid format): '{location}'")

    # Deduplicate
    unique_functions = []
    seen_ids = set()
    for func in function_info:
        if func["unique_id"] not in seen_ids:
            seen_ids.add(func["unique_id"])
            unique_functions.append(func)
    return unique_functions


def match_drivers_in_comments(driver_dir: Path, function_info: List[Dict]) -> List[Dict]:
    """
    Traverse driver files and match location tags in comments to link functions with drivers.
    """
    # File extensions to search
    source_extensions = ["*.cpp", "*.h", "*.c"]
    
    # Collect all driver file paths
    driver_files = []
    for ext in source_extensions:
        driver_files.extend(driver_dir.rglob(ext))

    if not driver_files:
        print(f"⚠️  Warning: no driver files found in directory '{driver_dir}'.")
        return function_info

    for file_path in driver_files:
        try:
            with file_path.open("r", encoding="utf-8", errors="ignore") as f:
                # Read only the file header for efficiency
                header_content = "".join(f.readline() for _ in range(200))

            for func in function_info:
                # Match if the function's location_tag appears in the header
                if func["location_tag"] in header_content:
                    driver_path_str = str(file_path)
                    if driver_path_str not in func["matched_fuzz_drivers"]:
                        func["matched_fuzz_drivers"].append(driver_path_str)
        except Exception as e:
            print(f"❌ Error processing file {file_path}: {e}")

    return function_info


# ========================= 3. Main Entry Point =========================

def main():
    """Main script entry point."""
    try:
        # --- 1. Load config ---
        # Assume config.toml is in current directory; could be passed via args in a real setup
        config = load_config(Path("config.toml"))
        print("✅ Config loaded successfully.")

        # --- 2. Build paths from config ---
        output_dir = Path(config['general']['output_dir'])
        driver_dir = Path(config['fuzzing_artifacts']['harness_dir'])
        
        input_json_path = output_dir / "process_blocks_depth_n.json"
        
        # Output file
        output_json_path = output_dir / "function_locations.json"

        # --- 3. Validate input files ---
        if not input_json_path.is_file():
            raise FileNotFoundError(f"Input file not found: {input_json_path}\n"
                                    "Make sure the previous step completed successfully.")
        if not driver_dir.is_dir():
             raise FileNotFoundError(f"Fuzz driver directory not found: {driver_dir}\n"
                                     "Check [fuzzing_artifacts].harness_dir in config.toml.")

        # --- 4. Load and process data ---
        print(f"⏳ Loading function info file: {input_json_path}...")
        with input_json_path.open("r", encoding="utf-8") as f:
            json_data = json.load(f)
        print(f"✅ Loaded {len(json_data)} function entries.")

        function_info = extract_target_functions(json_data)
        if not function_info:
            print("ℹ️ No target functions extracted from JSON. Exiting.")
            return
        print(f"✅ Extracted {len(function_info)} unique function instances to match.")

        print(f"🔍 Matching driver files in '{driver_dir}'...")
        function_info = match_drivers_in_comments(driver_dir, function_info)

        # --- 5. Save results ---
        print(f"⏳ Writing results to file: {output_json_path}...")
        with output_json_path.open("w", encoding="utf-8") as f:
            json.dump(function_info, f, ensure_ascii=False, indent=2)

        print("\n=== ✅ Matching completed! ===")
        print(f"Results saved to: {output_json_path}")

    except FileNotFoundError as e:
        print("\n❌ Error: required file or directory not found.")
        print(f"   Details: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyError as e:
        print("\n❌ Error: missing required key(s) in config.toml.")
        print(f"   Missing key: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unexpected error during processing: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
