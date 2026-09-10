#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import re
import sys
from pathlib import Path
from typing import Optional, Dict, List, Any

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
Using the TOML config, merge Comprehender static analysis info and fuzz driver mappings
into enriched_blocks_details.json to produce the final input for the LLM.
"""

# ========================= 1. Config Loading =========================

def load_config(config_path: Path = Path("config.toml")) -> dict:
    """Load config from a TOML file path."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(config_path, "rb") as f:
        return tomllib.load(f)

# ========================= 2. Core Matching Logic and Helpers =========================

def extract_location_tag(location: str) -> str:
    """Extract the 'filename:line:col' tag from a full location string."""
    if not location: return ""
    match = re.search(r'([^/\\]+:\d+:\d+)$', location)
    return match.group(1) if match else location

def strip_templates(name: str) -> str:
    """Remove template parameters from a C++ function name."""
    return re.sub(r'<[^<>]*>', '', name)

def pick_best_candidate(candidates: List[str]) -> Optional[str]:
    """Pick the best candidate using heuristics when weak matching returns multiple options."""
    def score(name: str) -> tuple:
        s = 0
        n = strip_templates(name)
        if n.startswith('pugi::'): s += 2
        if '::xml_node::' in n: s += 4
        if '::xpath_' in n or '::xpath::' in n: s -= 3
        depth = n.count('::')
        return (s, -depth, -len(n))
    return sorted(candidates, key=score, reverse=True)[0] if candidates else None

def weak_match(func_short_name: str, comp_funcs: Dict[str, Any]) -> Optional[str]:
    """Perform robust weak matching on scope boundaries using a short function name."""
    comp_keys = list(comp_funcs.keys())
    pattern = re.compile(r'(?:^|::)' + re.escape(func_short_name) + r'(?:$|::|<)')
    
    candidates = [
        key for key in comp_keys 
        if pattern.search(strip_templates(key)) and strip_templates(key).split('::')[-1] == func_short_name
    ]
    
    if not candidates: return None
    if len(candidates) == 1: return candidates[0]
    return pick_best_candidate(candidates)

def merge_data(processed_data: List[Dict], comp_data: Dict, func_locs_list: List[Dict]) -> List[Dict]:
    """
    Core logic to merge data.
    """
    comp_funcs = comp_data.get("functions", {})

    for block in processed_data:
        # 1. Handle main function (is_api: true)
        if block.get("is_api"):
            main_func_name = block.get("function", "")
            main_func_loc = block.get("location", "")
            
            # Match Comprehender info
            full_name = weak_match(main_func_name, comp_funcs)
            block["comprehender_info"] = comp_funcs.get(full_name) if full_name else None
            
            # Match fuzz driver
            tag = extract_location_tag(main_func_loc)
            drivers = [item.get("matched_fuzz_drivers", []) for item in func_locs_list if item.get("location_tag") == tag]
            # drivers is a list of lists; flatten and deduplicate
            block["matched_fuzz_drivers"] = list(set(d for sublist in drivers for d in sublist))

        # 2. Handle functions in the call chain (calling_functions_details)
        for func_detail in block.get("calling_functions_details", []):
            func_name = func_detail.get("function", "")
            func_loc = func_detail.get("location", "")
            
            # Match Comprehender info
            full_name = weak_match(func_name, comp_funcs)
            func_detail["comprehender_info"] = comp_funcs.get(full_name) if full_name else None
            
            # Match fuzz driver
            tag = extract_location_tag(func_loc)
            drivers = [item.get("matched_fuzz_drivers", []) for item in func_locs_list if item.get("location_tag") == tag]
            func_detail["matched_fuzz_drivers"] = list(set(d for sublist in drivers for d in sublist))
            
    return processed_data

# ========================= 3. Main Entry Point =========================

def main():
    """Main script entry point."""
    try:
        # --- 1. Load config ---
        config = load_config(Path("config.toml"))
        print("✅ Config loaded successfully.")

        # --- 2. Build paths from config ---
        output_dir = Path(config['general']['output_dir'])
        comp_path = Path(config['inputs']['comprehender_json'])
        
        # Input files are outputs from previous steps, located in output_dir
        processed_blocks_path = output_dir / "process_blocks_depth_n.json"
        function_locations_path = output_dir / "function_locations.json"
        
        # Final output file
        final_output_path = output_dir / "get_info_for_LLM.json"

        # --- 3. Validate all required input files ---
        required_files = [processed_blocks_path, comp_path, function_locations_path]
        for f in required_files:
            if not f.is_file():
                raise FileNotFoundError(f"Required input file not found: {f}")
        print("✅ All input files found.")

        # --- 4. Load data ---
        print("⏳ Loading JSON data files...")
        with open(processed_blocks_path, 'r', encoding='utf-8') as f: processed_data = json.load(f)
        with open(comp_path, 'r', encoding='utf-8') as f: comp_data = json.load(f)
        with open(function_locations_path, 'r', encoding='utf-8') as f: func_locs_list = json.load(f)
        print("✅ Data loaded.")

        # --- 5. Merge ---
        print("⏳ Merging Comprehender info and fuzz driver mappings...")
        final_data = merge_data(processed_data, comp_data, func_locs_list)
        print("✅ Data merge completed.")

        # --- 6. Save final result ---
        print(f"⏳ Writing final result to: {final_output_path}...")
        with open(final_output_path, 'w', encoding='utf-8') as f:
            json.dump(final_data, f, indent=2, ensure_ascii=False)

        print("\n=== ✅ All steps completed successfully! ===")
        print(f"Final analysis result saved to: {final_output_path}")

    except FileNotFoundError as e:
        print("\n❌ Error: file not found. Check paths in config.toml and ensure all prior scripts ran successfully.")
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
