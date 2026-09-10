# Useful Utilities for Running Fuzz Tests and Analyzing Results

This section describes a set of helper scripts to run fuzzing campaigns, collect crashes, and analyze coverage data. These tools streamline the reproduction of experiments and facilitate result parsing.

---

## `fuzz.py` — Run Fuzzing Campaigns

This script uses the generated fuzz driver to launch fuzzing experiments with AFL++.

### Setup
Before running, copy the template configuration:
```bash
cp fuzz.template.toml fuzz.toml
```

Edit `fuzz.toml` to define your fuzzing tasks. Each task is specified as a section with three fields:
- `target_name`: Name of the target library (e.g., `ngiflib`)
- `version`: Version tag (e.g., `latest`)
- `identification_name`: Identifier for the experiment (e.g., `promefuzz`)

For example, a task named `ngiflib.latest.promefuzz` defines a fuzzing run on `ngiflib` at version `latest` using the `promefuzz` harness.

Refer to the [template file](fuzz.template.toml) for a full example.

### Run Fuzzing
Start the fuzzing campaign with:
```bash
./fuzz.py -p ngiflib -v latest -fi promefuzz
```

This command:
- Creates a `tmux` session in the background,
- Launches **four parallel AFL++ instances**, each running for **24 hours**.

To monitor progress:
```bash
tmux a -t fuzz-aflpp
```

Results are saved in:  
`database/ngiflib/latest/out_promefuzz_24_x` (where `x` is the instance index).

---

## `crash.py` — Collect and Reproduce Crashes

After fuzzing, use this script to extract and reproduce detected crashes.

Ensure `fuzz.toml` is properly configured, then run:
```bash
./crash.py -p ngiflib -v latest -fi promefuzz
```

Crashes are saved to:  
`database/ngiflib/latest/crashes/`

Each crash is stored as a pair:
- `x.input`: The input triggering the crash,
- `x.log`: The console output and stack trace from AFL++.

### Analyze Crashes
To analyze collected crashes using PromeFuzz’s crash analyzer, navigate to the PromeFuzz root directory and run:
```bash
./PromeFuzz.py -F database/tinygltf/lib.toml analyze database/ngiflib/latest/crashes/*.log
```

This leverages crash analysis LLM to triage and summarize each crash.

---

## `gcov.py` — Collect GCov Coverage

This script extracts line and branch coverage using **GCC's `gcov`** tool from the fuzzing results.

Prerequisite: A configured `fuzz.toml`.

Run:
```bash
./gcov.py -p ngiflib -v latest -f promefuzz
```

Coverage data is saved to:  
`database/ngiflib/latest/gcov/`

Output includes:
- `coverage.csv`: Aggregated coverage over time,
- `gcov-x.json`: Per-hour detailed coverage (line and branch) in JSON format.

---

## `cov.py` — Collect LLVM Coverage

This script is functionally similar to `gcov.py`, but uses **LLVM's `llvm-cov`** for coverage collection.

---

## `generate_coverage.sh` — Generate Coverage Reports

This shell script merges `.profdata` files and generates both LCOV and JSON coverage summary reports for analyzing uncovered code.

### Setup
Configure the following variables in the script:
```bash
BASE_DIR="/root/cov_fuzz/database/pugixml/latest"
UTILS_DIR="/root/cov_fuzz/database/utils/pugixml/latest"
```

### Run
```bash
./generate_coverage.sh
```

### Output
- `$COV_DIR/merged.profdata`: Merged profile data
- `$COV_DIR/coverage_full.info`: LCOV format coverage report
- `$COV_DIR/coverage_summary.json`: JSON summary with line, branch, and function coverage

---

## `update_toml_paths.py` — Generate File Path Mappings

This Python script generates file path mappings between coverage files and source files by cross-referencing coverage data with `meta.json`.

### Setup
Configure paths in the `CONFIG` dictionary:
```python
CONFIG = {
    "coverage_json_path": "/root/cov_fuzz/database/utils/pugixml/latest/cov/coverage_summary.json",
    "meta_json_path": "/root/cov_fuzz/database/pugixml/latest/out/preprocessor/meta.json",
    "output_json_path": "/root/cov_fuzz/coverageAnalysis/pugixml/file_mappings.json"
}
```

### Run
```bash
python update_toml_paths.py
```

### Options
- `--all`: Process all files including headers (default: source files only)

### Output
Generates a JSON file containing mappings between:
- `target_source_file`: Source file paths
- `coverage_source_file`: Coverage file paths
