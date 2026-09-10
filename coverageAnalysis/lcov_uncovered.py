import json
import os 
import tomllib

def extract_uncovered(lcov_file):
    results = []
    current = None

    try:
        with open(lcov_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line.startswith("SF:"):  # Source file
                    if current:
                        results.append(current)
                    current = {"file": line[3:], "uncovered_lines": []}
                elif line.startswith("DA:"):  # Line execution count
                    _, data = line.split(":", 1)
                    line_no, count = data.split(",", 1)
                    try:
                        if int(count) == 0:
                            current["uncovered_lines"].append(int(line_no))
                    except ValueError:
                        print(f"⚠️ Warning: failed to parse line number or coverage count from DA line: {line}", file=sys.stderr)
                        continue
                elif line.startswith("end_of_record"):
                    if current:
                        results.append(current)
                        current = None
    except FileNotFoundError:
        print(f"❌ Error: LCOV input file not found: {lcov_file}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"❌ Error: failed to read or parse LCOV file {lcov_file}: {e}", file=sys.stderr)
        sys.exit(1)

    # Ensure the last file's results are added after the loop ends
    if current:
        results.append(current)

    return results

def load_config(config_path="config.toml"):
    try:
        with open(config_path, "rb") as f:  # tomllib in Python 3.11+ requires binary mode
            return tomllib.load(f)
    except FileNotFoundError:
        print(f"❌ Error: config file not found: {config_path}", file=sys.stderr)
        sys.exit(1)
    except tomllib.TomlDecodeError as e:
        print(f"❌ Error: failed to parse config file {config_path}: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    # Load configuration
    config_path = "config.toml"
    config = load_config(config_path)

    # Get output directory
    output_dir = config['general']['output_dir']

    os.makedirs(output_dir, exist_ok=True)
    print(f"✅ Ensured output directory exists: {output_dir}")

    # Build full output file path
    output_file_path = os.path.join(output_dir, "uncovered.json")

    # Extract uncovered line info
    print(f"⏳ Extracting uncovered lines from LCOV file '{config['inputs']['lcov_info']}'...")
    uncovered = extract_uncovered(config["inputs"]["lcov_info"])  # your LCOV file

    # Write JSON file
    print(f"⏳ Writing uncovered line data to: {output_file_path}")
    try:
        with open(output_file_path, "w", encoding="utf-8", errors="ignore") as out:  # add encoding handling
            json.dump(uncovered, out, indent=2, ensure_ascii=False)  # keep non-ASCII characters
        print(f"✅ Uncovered line data written to '{output_file_path}'")
    except Exception as e:
        print(f"❌ Error: failed to write JSON file '{output_file_path}': {e}", file=sys.stderr)
        sys.exit(1)
