import json
import sys
from pathlib import Path
from typing import Dict, Tuple, List

# For Python 3.11+
try:
    import tomllib
# For Python < 3.10, needs 'pip install toml'
except ImportError:
    try:
        import toml as tomllib
    except ImportError:
        print("Error: please install the 'toml' library (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

# ========================= Config =========================
def load_file_mappings(config_path: str = "config.toml") -> Dict[str, str]:
    """
    Read source/coverage file mappings from TOML config.
    Returns a {source_file: coverage_file} dict.
    """
    with open(config_path, "rb") as f:
        config = tomllib.load(f)
    
    source_files = config["file_mappings"]["target_source_file"]
    coverage_files = config["file_mappings"]["coverage_source_file"]

    # Support single file (string) or multiple files (list)
    if isinstance(source_files, str):
        source_files = [source_files]
    if isinstance(coverage_files, str):
        coverage_files = [coverage_files]
        
    if len(source_files) != len(coverage_files):
        raise ValueError("Config error: 'target_source_file' and 'coverage_source_file' must have the same list length.")

    # Create source-to-coverage mapping
    return dict(zip(source_files, coverage_files))

# ==========================================================


def parse_lcov_info(info_file_path: str, target_file: str) -> Dict[int, int]:
    """Parse LCOV info file and extract line coverage for target_file."""
    line_coverage = {}
    current_file = None

    with open(info_file_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            if line.startswith("SF:"):
                # LCOV path may be relative or absolute; do a simple match
                # The key is matching the filename across filesystems
                if Path(line[3:]).name == Path(target_file).name:
                     current_file = line[3:]
                else:
                    current_file = None
                continue

            if current_file and line.startswith("DA:"):
                da_parts = line[3:].split(",")
                if len(da_parts) != 2:
                    continue
                try:
                    line_num = int(da_parts[0].strip())
                    cover_count = int(da_parts[1].strip())
                    line_coverage[line_num] = cover_count
                except ValueError:
                    continue

            if line.startswith("ER:"):
                current_file = None

    return line_coverage


def check_line_executed(line_coverage_dict: Dict[int, int], target_line: int) -> int:
    """Check whether a line is covered."""
    return line_coverage_dict.get(target_line, 0)


def expand_uncovered_items(items: List[str]) -> List[int]:
    """Expand ['4444','4794-4800'] into [4444, 4794, ..., 4800]."""
    out = []
    for s in items:
        s = str(s).strip()
        if "-" in s:
            a, b = map(int, s.split("-", 1))
            if a > b:
                a, b = b, a
            out.extend(range(a, b + 1))
        elif s:
            out.append(int(s))
    return out


def main(blocks_json_file: str, lcov_info_file: str, target_line: int, file_mapping: Dict[str, str], precise_source_file: str) -> Tuple[int, bool, int]:
    with open(blocks_json_file, "r", encoding="utf-8") as f:
        blocks = json.load(f)

    # 1. Find block containing target line with precise file path match
    target_block = None
    for blk in blocks:
        # First check whether 'file' matches the precise source path
        if blk.get("file") == precise_source_file:
            blk_uncovered_lines = expand_uncovered_items(blk.get("uncovered_lines", []))
            if target_line in blk_uncovered_lines:
                target_block = blk
                break  # Stop once the precise match is found

    if target_block is None:
        # Clear error message indicating which file failed
        print(f"❌ Line {target_line} not found in file '{precise_source_file}' (no matching block or uncovered line).")
        return 0, False, 0

    # 2. Use precise_source_file directly as the source file path
    source_file = precise_source_file
    
    
    target_coverage_file = file_mapping.get(source_file)
    if not target_coverage_file:
        print(f"❌ Could not find coverage_source_file for source file '{source_file}' in config.toml.")
        return 0, False, 0

    print(f"ℹ️ Target line {target_line} is in source file: {source_file}")
    print(f"ℹ️ Will check using coverage file: {target_coverage_file}")

    lines_to_check = expand_uncovered_items(target_block.get("uncovered_lines", []))
    total_uncovered_lines = len(lines_to_check)
    if total_uncovered_lines == 0:
        print(f"❌ Target block has empty uncovered_lines")
        return 0, False, 0

    # 3. Parse LCOV info
    line_coverage = parse_lcov_info(lcov_info_file, target_coverage_file)
    if not line_coverage:
        print(f"❌ No data for target file found in LCOV info: {target_coverage_file}")
        print("   Hint: confirm that this path matches the one after 'SF:' in the LCOV info.")
        return 0, False, total_uncovered_lines

    covered_count = 0
    print(f"\n{'Line':<6} | Coverage")
    print("-" * 20)
    for ln in lines_to_check:
        exec_count = check_line_executed(line_coverage, ln)
        if exec_count > 0:
            print(f"{ln:<6} | Covered ✅")
            covered_count += 1
        else:
            print(f"{ln:<6} | Not covered ❌")

    is_fully_covered = (covered_count == total_uncovered_lines)
    return covered_count, is_fully_covered, total_uncovered_lines


if __name__ == "__main__":
    if len(sys.argv) != 5:
        print(f"Usage: python {sys.argv[0]} <blocks.json path> <LCOV info path> <target line> <source file path>")
        print(f"Example: python {sys.argv[0]} get_info_for_LLM.json coverage_full.info 4444 /path/to/source.c")
        sys.exit(1)

    blocks_json_file = sys.argv[1]
    lcov_info_file = sys.argv[2]
    try:
        target_line = int(sys.argv[3])
    except ValueError:
        print(f"❌ Target line must be an integer (input: {sys.argv[3]})", file=sys.stderr)
        sys.exit(1)
    
    cli_source_file = sys.argv[4]

    try:
        # Read file mappings from toml
        file_mapping = load_file_mappings("config.toml")

        covered_count, is_fully_covered, total_uncovered_lines = main(
            blocks_json_file, lcov_info_file, target_line, file_mapping, cli_source_file
        )

        print(f"\n=== Summary ===")
        print(f"Total lines to check: {total_uncovered_lines}")
        print(f"Covered lines: {covered_count}")
        print(f"Function fully covered: {'Yes' if is_fully_covered else 'No'}")

        sys.exit(0 if is_fully_covered else 1)

    except (FileNotFoundError, KeyError, ValueError) as e:
        print(f"\n❌ Error occurred: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unknown error occurred: {e}", file=sys.stderr)
        sys.exit(1)
