import os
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
        print("Error: Please install the 'toml' library (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

# ========================= 1. Config Loading =========================
def load_config(config_path: Path = Path("config.toml")) -> dict:
    """Load configuration from the specified TOML file path."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(config_path, "rb") as f:
        return tomllib.load(f)

# ========================= 2. LCOV Path Alignment Logic =========================
def process_lcov_file(
    lcov_input_path: Path, 
    lcov_output_path: Path, 
    coverage_to_target_map: Dict[str, str]
):
    """
    Read an LCOV report, replace coverage_source_file paths with
    target_source_file paths, and write the modified report to a new file.
    
    Args:
        lcov_input_path: Path to the original LCOV .info file.
        lcov_output_path: Path to write the modified LCOV .info file.
        coverage_to_target_map: Dict mapping coverage paths (keys) to target paths (values).
    """
    print("--- Starting LCOV path alignment ---")
    print(f"Input LCOV file: {lcov_input_path}")
    print(f"Output LCOV file: {lcov_output_path}")
    
    replacements_made = 0
    
    try:
        # Use errors='ignore' to avoid read failures due to encoding issues
        with open(lcov_input_path, 'r', encoding='utf-8', errors='ignore') as infile, \
             open(lcov_output_path, 'w', encoding='utf-8') as outfile:
            
            for line in infile:
                if line.startswith("SF:"):
                    original_coverage_path = line[3:].strip()
                    # Check whether this coverage path exists in the mapping
                    if original_coverage_path in coverage_to_target_map:
                        new_target_path = coverage_to_target_map[original_coverage_path]
                        # Build the new SF line
                        new_line = f"SF:{new_target_path}\n"
                        outfile.write(new_line)
                        replacements_made += 1
                        print(f"  ✨ Replaced path: '{original_coverage_path}' -> '{new_target_path}'")
                    else:
                        # If no mapping found, write the original line
                        outfile.write(line)
                        # print(f"  Skipped: '{original_coverage_path}' (mapping not found)")
                else:
                    # For all other lines, write as-is
                    outfile.write(line)
                    
        print(f"\n✅ LCOV path alignment complete. Replaced {replacements_made} paths.")
        print(f"Modified LCOV report saved to: {lcov_output_path}")
        
    except FileNotFoundError:
        print(f"❌ Error: Input LCOV file not found: {lcov_input_path}", file=sys.stderr)
        sys.exit(1)
    except IOError as e:
        print(f"❌ Error: Failed to write output LCOV file {lcov_output_path}: {e}", file=sys.stderr)
        sys.exit(1)

# ========================= 3. Main Entry Point =========================
def main():
    try:
        # Load config from config.toml
        config = load_config()
        print("✅ Config loaded successfully.")

        # Extract LCOV input path and output directory from config
        lcov_input_path = Path(config['inputs']['lcov_info'])
        output_dir = Path(config['general']['output_dir'])
        
        # Define the output path for the modified LCOV report
        lcov_output_path = output_dir / "coverage_full_aligned.info"

        # Get file mappings from config
        source_files_config = config['file_mappings']['target_source_file']
        coverage_files_config = config['file_mappings']['coverage_source_file']

        # Ensure config items are lists to handle a single string value
        if isinstance(source_files_config, str):
            source_files = [source_files_config]
        elif isinstance(source_files_config, list):
            source_files = source_files_config
        else:
            raise TypeError("Config 'target_source_file' must be a string or a list of strings.")

        if isinstance(coverage_files_config, str):
            coverage_files = [coverage_files_config]
        elif isinstance(coverage_files_config, list):
            coverage_files = coverage_files_config
        else:
            raise TypeError("Config 'coverage_source_file' must be a string or a list of strings.")
            
        if len(source_files) != len(coverage_files):
            raise ValueError(
                "Config error: 'target_source_file' and 'coverage_source_file' lists must have the same length."
            )

        # Build the required mapping: coverage_path -> target_path
        coverage_to_target_map = {cov_path: target_path for cov_path, target_path in zip(coverage_files, source_files)}
        
        print(f"\n--- Loaded file mappings ({len(coverage_to_target_map)} pairs) ---")
        for cov, target in coverage_to_target_map.items():
             print(f"  Coverage path: '{cov}' -> Target path: '{target}'")
        print("-----------------------------------------\n")


        # Ensure output directory exists
        output_dir.mkdir(parents=True, exist_ok=True)

        # Process the LCOV file
        process_lcov_file(lcov_input_path, lcov_output_path, coverage_to_target_map)
        
        print("\n🎉 LCOV path alignment completed successfully!")

    except (FileNotFoundError, KeyError, ValueError, TypeError) as e:
        print(f"\n❌ Error occurred: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unknown error occurred: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
