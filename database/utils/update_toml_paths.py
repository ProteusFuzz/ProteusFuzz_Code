import json
import os
import sys

# ==============================================================================
#  Configuration Area
# ==============================================================================
CONFIG = {
    # 1. Path to JSON file containing coverage statistics
    "coverage_json_path": "/root/cov_fuzz/database/utils/pugixml/latest/cov/coverage_summary.json",

    # 2. Path to project's meta.json file
    "meta_json_path": "/root/cov_fuzz/database/pugixml/latest/out/preprocessor/meta.json",

    # 3. Generated path list will be saved to this new JSON file
    "output_json_path": "/root/cov_fuzz/coverageAnalysis/pugixml/file_mappings.json"
}
# ==============================================================================


def generate_file_mappings_json(coverage_json_path: str, meta_json_path: str, output_json_path: str, process_all: bool = False):
    """
    Generate a list of source file and coverage file paths based on coverage data and meta.json.

    :param coverage_json_path: Path to the JSON file containing coverage data.
    :param meta_json_path: Path to meta.json file.
    :param output_json_path: Path where the generated path list will be saved.
    :param process_all: If True, process all files appearing in coverage (including headers). Default False.
    """
    print("--- Starting to generate file path mapping JSON ---")

    # --- 1. Load all required files ---
    try:
        with open(coverage_json_path, 'r', encoding='utf-8') as f:
            coverage_data = json.load(f)
        print(f"✅ Successfully loaded coverage file: {coverage_json_path}")

        with open(meta_json_path, 'r', encoding='utf-8') as f:
            meta_data = json.load(f)
        print(f"✅ Successfully loaded meta.json: {meta_json_path}")

    except FileNotFoundError as e:
        print(f"❌ Error: File not found -> {e}", file=sys.stderr)
        print("   Hint: Please check if the paths in the CONFIG dictionary at the top of the script are correct.", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"❌ Error: Failed to parse file -> {e}", file=sys.stderr)
        sys.exit(1)

    # Prepare meta.json functions module for searching
    meta_functions = meta_data.get("functions", {})
    if not meta_functions:
        print("❌ Error: 'functions' module not found in meta.json.", file=sys.stderr)
        sys.exit(1)

    # --- 2. Prepare new path lists ---
    new_target_paths = []
    new_coverage_paths = []

    # Common C/C++ file extensions
    source_exts = {'.c', '.cc', '.cpp', '.cxx'}
    header_exts = {'.h', '.hpp'}
    c_family_exts = source_exts | header_exts  # Available for future extension

    print("\n--- Starting to traverse coverage data and match source file paths ---")

    # First collect all files, categorized into source files and header files
    source_files = []
    header_files = []
    
    for coverage_path, stats in coverage_data.items():
        ext = os.path.splitext(coverage_path)[1].lower()
        if ext in source_exts:
            source_files.append((coverage_path, stats))
        elif ext in header_exts:
            header_files.append((coverage_path, stats))
    
    # Based on --all flag to determine processing scope
    if process_all:
        files_to_process = source_files + header_files
        print(f"With --all: processing {len(source_files)} source files + {len(header_files)} header files (total {len(files_to_process)} files)")
    else:
        # If source files exist, only process source files; otherwise process header files
        files_to_process = source_files if source_files else header_files
        if source_files:
            print(f"Found {len(source_files)} source files, will only process source files")
        else:
            print(f"No source files found, will process {len(header_files)} header files")

    # --- 3. Traverse selected files, filter and find matches ---
    for coverage_path, stats in files_to_process:
        filename = os.path.basename(coverage_path)
        print(f"\nProcessing file: {filename}")

        found_target_path = None
        # Search in meta.json functions
        for func_info in meta_functions.values():
            loc_range = func_info.get('locRange', '')
            # Check if filename exists in locRange string
            if filename in loc_range:
                # Extract path from locRange (e.g., "/path/to/source.c:10:1 -> ...")
                found_target_path = loc_range.split(':', 1)[0].strip()
                break  # Stop at first match

        if found_target_path:
            print(f"  - Coverage file: {coverage_path}")
            print(f"  - Match success! Source file: {found_target_path}")
            new_coverage_paths.append(coverage_path)
            new_target_paths.append(found_target_path)
        else:
            print(f"  - ⚠️ Warning: Source file path for {filename} not found in meta.json.")

    # --- 4. Build final JSON output structure ---
    output_data = {
        "target_source_file": new_target_paths,
        "coverage_source_file": new_coverage_paths
    }

    # --- 5. Write generated path list to JSON file ---
    print(f"\n--- Preparing to write path mappings to JSON file ---")
    print(f"Found {len(new_target_paths)} valid file mappings.")

    try:
        # Ensure output directory exists
        os.makedirs(os.path.dirname(output_json_path) or '.', exist_ok=True)
        with open(output_json_path, 'w', encoding='utf-8') as f:
            json.dump(output_data, f, indent=2, ensure_ascii=False)
        print(f"\n✅ File path mappings successfully generated and saved to: {output_json_path}")
    except IOError as e:
        print(f"❌ Error: Failed to write JSON file -> {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    # Simple command line parsing: --all flag enables processing all files
    process_all_flag = ("--all" in sys.argv)
    if process_all_flag:
        print("Detected --all argument: will collect all files appearing in coverage (including headers)")
    else:
        print("--all not used: will use default strategy (prefer source files, then headers)")

    # Get paths from CONFIG dictionary and execute main function
    generate_file_mappings_json(
        CONFIG["coverage_json_path"],
        CONFIG["meta_json_path"],
        CONFIG["output_json_path"],
        process_all=process_all_flag
    )
