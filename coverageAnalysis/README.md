# CoverageAnalysis

CoverageAnalysis is one of the core components of the ProteusFuzz project, an automated coverage-guided fuzzing toolchain based on coverage feedback. It analyzes existing fuzzing coverage data and leverages LLMs to generate new fuzzing drivers and test seeds for incremental exploration of uncovered code paths.

## Added adaptive workflows

Use Python 3.12 or newer as required by the repository's `pyproject.toml`.
`run_adaptive.sh` selects the repository's `.venv` environment and places it on
`PATH` for pipeline and generator subprocesses. To run the coverage pipeline
separately, activate that environment first (`source ../.venv/bin/activate`).
Copy `config.template.toml` to `config.toml` and replace its example paths with
the target project's paths. The adaptive JSON config below is separate from
that existing coverage-analysis TOML config.

The paper-aligned entry point is `adaptive_controller.py`. It owns one fuzzing
process and a single remaining wall-time budget, refreshes LCOV coverage during
fuzzing, and reacts to a sustained plateau. Each cycle stops its fuzzing process,
runs the dominator selector, checks the selected API path against a runtime
trace, and sends the target, active harness, trace, and static knowledge to a
diagnostic LLM. A data constraint invokes seed generation; a missing state
invokes harness generation after an MDG path lookup; an inconclusive diagnosis
continues fuzzing. Exactly one target and one remediation are processed per
cycle. The generated artifact must pass the configured validation command
before it is copied into the next corpus or driver directory. The controller
then starts fuzzing again with the remaining time.

Library integration is configured through commands in the adaptive JSON:

| Command | Responsibility |
| --- | --- |
| `prepare_fuzz_command` | Build the fuzz target from the active harness. |
| `fuzz_command` | Run the fuzzing process in the foreground. |
| `coverage_refresh_command` | Replay the corpus and write LCOV coverage. |
| `pipeline_command` | Select a target and prepare its knowledge input. |
| `trace_command` | Write runtime API calls and observed evidence. |
| `seed_validate_command` / `harness_validate_command` | Validate the candidate against the selected target. |

The caller supplies these commands for the target library. See the
[root README](../README.md#6-configure-coverage-analysis-and-generation) for configuration and
[root README](../README.md#7-run-adaptive-fuzzing) for controller invocation.

Copy `adaptive_config.example.json` to a project-specific JSON config and fill
in the absolute paths and shell commands. Do not put API keys in this file.
Set `PROTEUS_LLM_API_KEY` in the process environment; optionally override
`PROTEUS_LLM_API_URL`, `PROTEUS_DIAGNOSTIC_MODEL`, or `PROTEUS_LLM_MODEL`.

```bash
./run_adaptive.sh campaign --config /path/to/adaptive_config.json
# For a short integration run, stop after one plateau:
./run_adaptive.sh campaign --config /path/to/adaptive_config.json --once
# Diagnose and remediate one already collected plateau:
./run_adaptive.sh resolve --config /path/to/adaptive_config.json
```

Before starting an experiment, run a read-only preflight with the same account
and environment that will run the campaign:

```bash
./run_adaptive.sh campaign --config /path/to/adaptive_config.json --check-only
```

The controller also runs this check automatically at startup. It checks static
inputs, generator TOML and its input files, working directories, and writable
output paths. Optional `static_knowledge_json` and `metadata_dependency_graph`
may be omitted or set to null; configured paths must contain valid JSON objects.
Pipeline/trace/coverage outputs may be absent when a producer command is
configured, but must exist and be valid immediately after that stage. A missing
or malformed remediation input after a plateau is recorded as `input_failed`;
the campaign keeps the existing harness and proceeds to its next fuzzing cycle.
`--once` still stops after the first resolution, including a failed resolution.
Missing coverage during polling fails immediately and cleans up the owned
fuzzing process, rather than waiting on a report that was never produced.
These checks do not execute project commands or inspect arbitrary dependencies
inside shell scripts; those commands still report their own build/runtime errors.

The project trace command must write JSON containing observed `called_apis`,
`states`, and relevant execution/variable evidence; `target_reachable` may be
set to `false` when the target is outside the active harness's path. The MDG
JSON uses `nodes` keyed by state ID (each with `producer_api`) and `edges`
containing `from`/`to` state IDs. `__entry__` is the initial state. Missing
trace/MDG evidence causes a clear failure instead of inventing a harness path.
The seed and harness validation commands must compile/run the artifact and
check the selected line's coverage. A harness campaign requires
`prepare_fuzz_command` to rebuild the target after the accepted driver replaces
`active_harness`; the previous driver is backed up beside it. The fuzzing command must remain in the process
group started by this controller (use `exec` in a shell command) so it can be
stopped at a plateau.

The paper does not publish the exact plateau thresholds, experiment configs,
runtime traces, or MDG files used for Table V. This implementation follows the
published control flow; it does not claim numerical reproduction of Table V.

#### 1. Adaptive triggering

`adaptive_trigger.py` and the optional `database/utils/fuzz.py --adaptive-*`
flags are lower-level one-shot monitors. Use the controller above for the
iterative Algorithm 1 workflow.

#### 2. Kaitai binary seed workflow

Set `[seed_generation].binary_mode = "kaitai"` in `config.toml`. Binary examples
that are valid UTF-8 can be forced with `seed_mode = "binary"`. The workflow
uses `KaitaiSeedGenerator`: the LLM proposes a KSY, `ksc` compiles it,
compiler errors are fed back for up to four refinements, and the LLM supplies
field values. A deterministic serializer builds the payload, which the
generated Kaitai Python parser must consume fully. The existing selector
bytes are prepended afterward. The seed and its `.ksy` are saved together.
Install the Kaitai Struct compiler (`ksc` or `kaitai-struct-compiler`), the
`kaitaistruct` Python runtime, and PyYAML. The default `kaitai_compiler =
"auto"` finds either executable; set an absolute path if needed.
The serializer supports fixed endian integers, fixed/content bytes, sized
strings, nested types, and `repeat: expr`. Unsupported KSY features fail
explicitly. When the diagnostic agent passes seed constraints, the LLM first
modifies the compiled KSY for those constraints and compiles it again before
field serialization. Set `binary_mode = "hex"` to retain the old direct hex workflow.

#### 3. Dominator target selection

Run `./run_pipeline.sh --target-selection dominator` or set
`[target_selection].mode = "dominator"` in `config.toml`. After API chains are
built, the pipeline considers only uncovered functions with an API path,
constructs a structured intraprocedural C/C++ CFG with tree-sitter, computes
dominators, and emits exactly one uncovered line with the most dominated
uncovered CFG nodes. The selected line and impact score appear in
`api_chains_final_depth_n.json`. Functions containing switch, goto, try, or
other unmodeled control flow are skipped; an error is raised if no defensible
target exists. The default is now `dominator`; `batch` preserves the legacy mode.
Install `tree-sitter`, `tree-sitter-c`, and `tree-sitter-cpp` from the project
requirements.

Run the focused tests from the repository root with
`python3 -m unittest discover -s coverageAnalysis/tests -p 'test_*.py'`.
The Kaitai CLI integration test uses a real compiler when `ksc` or
`kaitai-struct-compiler` is on `PATH`, or when `KAITAI_COMPILER` points to it.

## Prerequisites

### System Dependencies

| Dependency | Version | Description |
|------------|---------|-------------|
| Python | ≥ 3.10 | Primary programming language |
| libclang | ≥ 14.0 | AST parsing and call graph construction |
| LLVM/Clang | ≥ 14.0 | Coverage collection toolchain |
| LCOV | - | GCC coverage report analysis tool |
| AFL++ | ≥ 4.0c | Fuzzing engine |
| GNU Make | - | Build tool |

### Python Dependencies

```bash
# Install the Python packages, including libclang bindings, Kaitai runtime,
# PyYAML and tree-sitter grammars, from the project root.
pip install -r requirements.txt
```

### Hardware Requirements

- **Memory**: 16GB+ recommended (multiprocess AST parsing requires significant memory)
- **Storage**: 50GB+ free space recommended (for coverage reports, drivers, and seeds)
- **CPU**: Multi-core processor (supports `--cpu-cores` for parallel processing)

## Quick Start

### 1. Configure the Project

Edit `config.toml`, copy the contents from `config.template.toml`, and configure it for your target library. Most parameters only require replacing the library name; see template comments for parameter descriptions.

**The following parameters typically require customization:**

- `[file_mappings]`: Copy the path list generated by `update_toml_paths.py` and fill `target_source_file` and `coverage_source_file` lists respectively.

- `[seed_generation]`:
  - `entry_driver_path`: Check your target library's driver directory and fill in the path based on the file extension (`.c` or `.cpp`).
  - `example_seed_path`: Select any structurally complete seed file from the library's seed directory.

After configuration, run `python3 align_lcov_paths.py` to generate path-aligned LCOV reports. The script will output the path to the modified LCOV report; update the `lcov_info` parameter in the `[inputs]` section of `config.toml` with this path.

### 2. Run the Full Pipeline

```bash
python3 hybrid_builder.py        # Build hybrid corpus (merge seeds from different sources)

# Execute the complete 6-step coverage analysis pipeline
./run_pipeline.sh
```

> **Note**: The automatic driver generation and verification step (`auto_coverage.py`) is optional. You may skip it and proceed with subsequent steps following the main project README.

### 3. Auto Generate and Verify Drivers

```bash
# Use 8 CPU cores, with up to 4 parallel jobs per subprocess
python3 auto_coverage.py --cpu-cores 8 --max-jobs 4

# Resume from a specific block (checkpoint resume)
python3 auto_coverage.py --start-block 10 --cpu-cores 8
```

## Project Architecture

### Directory Structure

```
coverageAnalysis/
├── chains/                      # API call chain analysis module
│   ├── ast_builder.py           # Parse C/C++ and build call graphs using libclang
│   ├── graph_utils.py           # BFS algorithm for call chain discovery
│   ├── api_matcher.py           # API function matching
│   ├── uncovered_processor.py   # Uncovered function processing
│   └── models.py                # FunctionInfo data model
│
├── harness_generator/           # Fuzz driver generation module
│   ├── llm_client.py            # LLM API client
│   ├── data_extractor.py        # Data extraction
│   ├── chain_processor.py        # Call chain processing
│   ├── driver_reader.py          # Driver file reading
│   └── main.py                  # Driver generation entry point
│
├── seed_generator/              # Test seed generation module
│   ├── llm_client.py            # LLM client
│   ├── entry_driver_selector.py  # Parse entry driver selector bytes
│   └── seed_reader.py            # Seed file reading
│
├── config.template.toml         # Configuration template
├── run_pipeline.sh              # Full pipeline script
├── auto_coverage.py             # Automatic driver generation and verification
└── ...
```

### Data Flow Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                      Coverage Analysis Pipeline                       │
└─────────────────────────────────────────────────────────────────────┘

  LCOV Coverage Report
         │
         ▼
  ┌──────────────────┐
  │ 0. Path Fix      │  fix_compile_commands_paths.py
  └────────┬─────────┘
           │
         1. ▼
  ┌──────────────────┐
  │ Extract Uncovered Lines │  lcov_uncovered.py
  └────────┬─────────┘         Output: uncovered.json
           │
         2. ▼
  ┌──────────────────┐
  │ Get Function Ranges │  get_functions.py
  └────────┬─────────┘         Output: functions.json
           │
         3. ▼
  ┌──────────────────┐
  │ Build API Chains │  api_chains_main.py --max-chains-per-func 5
  └────────┬─────────┘         Output: api_chains_final_depth_n.json
           │
         4. ▼
  ┌──────────────────┐
  │ Merge Blocks     │  process_blocks_depth_n.py
  └────────┬─────────┘         Output: process_blocks_depth_n.json
           │
         5. ▼
  ┌──────────────────┐
  │ Match Functions to Drivers │  function_analyzer.py
  └────────┬─────────┘         Output: function_locations.json
           │
         6. ▼
  ┌──────────────────┐
  │ Generate LLM Inputs │  get_info_for_LLM.py
  └────────┬─────────┘         Output: get_info_for_LLM.json
           │
           ▼
  ┌─────────────────────────────────────────────────────────────────┐
  │                   Driver/Seed Generation Phase                   │
  └─────────────────────────────────────────────────────────────────┘

  get_info_for_LLM.json
         │
         ├──▶ generate_harness_main.py ──▶ LLM API ──▶ driver_*.c
         │                                              │
         │                                              ▼
         │                                    run_coverage.sh
         │                                              │
         │                                              ▼
         │                              coverage_validator.py
         │                                              │
         │                    ┌─────────────────────────┘
         │                    ▼
         │              ASan/UBSan?
         │                    │
         │            ┌───────┴───────┐
         │            ▼               ▼
         │        Compile Errors  Runtime Errors
         │            │               │
         │            ▼               ▼
         │      --sanitize      --sanitize (ASan/UBSan)
         │            │               │
         │            └───────┬───────┘
         │                    ▼
         │              LLM Repair
         │                    │
         └────────────────────┘
                         │
                         ▼
              Re-compile and Verify Coverage
```

### Core Modules

| Module | Responsibility | Key Dependencies |
|--------|----------------|-------------------|
| `chains/` | Parse C/C++ source using libclang, build precise call graphs, use BFS to trace call chains from target functions to API functions | libclang Python binding |
| `harness_generator/` | Call LLM API to generate/fix fuzz drivers with retry and error handling | OpenAI/Grok-compatible API |
| `seed_generator/` | Call LLM to generate test input seeds, parse entry driver selector bytes | OpenAI/Grok-compatible API |

## Configuration

### Configuration Template (config.template.toml)

#### [general] Section

| Parameter | Type | Description |
|-----------|------|-------------|
| `output_dir` | string | Main output directory for scripts |

#### [inputs] Section

| Parameter | Type | Description |
|-----------|------|-------------|
| `lcov_info` | string | Path to LCOV coverage report generated after first fuzzing round |
| `meta_json` | string | Path to metadata file generated by Preprocessor |
| `info_json` | string | Path to info file generated by Preprocessor |
| `api_json` | string | Path to API list file |
| `comprehender_json` | string | Path to documentation knowledge file generated by Comprehender |
| `compile_commands` | string | Path to compile_commands.json |
| `aflpp_driver` | string | Path to AFL++ driver binary |
| `cov_driver` | string | Path to coverage driver binary |

#### [file_mappings] Section

| Parameter | Type | Description |
|-----------|------|-------------|
| `target_source_file` | list | Target source file paths as recorded in meta.json |
| `coverage_source_file` | list | Same source file paths as they appear in the LCOV coverage report |

**Note**: Both lists must be in corresponding order. If paths differ, run `align_lcov_paths.py` first for path alignment.

#### [next_round] Section

| Parameter | Type | Description |
|-----------|------|-------------|
| `collected_seeds_dir` | string | Directory for collected/modified seeds (for driver-only generation) |
| `seed_seed` | string | Input directory for second-round fuzzing with newly generated seeds |
| `seed_both` | string | Input directory for second-round fuzzing using both seeds and drivers |
| `seed_path` | string | Directory for pruned first-round results |
| `seed_test` | string | Directory for seeds used in driver testing |
| `new_driver_base_dir` | string | Root directory for newly generated drivers in the next round |
| `new_seeds_dir` | string | Directory for newly generated seeds in the next round |

#### [seed_generation] Section

| Parameter | Type | Description |
|-----------|------|-------------|
| `entry_driver_path` | string | Entry driver path, used as the main entry point for dispatching to different test drivers |
| `example_seed_path` | string | Example seed path, provides a valid seed reference for the LLM |

### Shell Script Environment Variables

#### run_coverage.sh

| Environment Variable | Default | Description |
|----------------------|---------|-------------|
| `TIMEOUT_SEC` | 60 | Timeout per seed (seconds) |
| `TIMEOUT_PERCENTAGE_THRESHOLD` | 30 | Timeout percentage threshold (%), abandon driver if exceeded |
| `MAX_JOBS` | 4 | Number of parallel jobs (used during compilation) |
| `PROFDATA_THREADS` | Same as MAX_JOBS | profdata merge thread count |
| `TMPFS_PROFRAW_DIR` | /root/cov_fuzz/tmpfs_profraw | tmpfs directory (for profraw files) |
| `FORCE_DISK` | 0 | Force use of regular disk instead of tmpfs |
| `TMPFS_LOW_THRESHOLD_MB` | 2048 | Low space threshold for tmpfs (MB) |
| `DRY_RUN_SEED_COUNT` | 10 | Number of seeds used for Dry Run |
| `STEP3_WALL_TIMEOUT` | 2000 | Total timeout for Step 3 (seconds) |

### Command-Line Arguments

#### auto_coverage.py

| Argument | Default | Description |
|----------|---------|-------------|
| `--start-block` | 0 | Starting block index, supports checkpoint resume |
| `--cpu-cores` | Half of system cores | Available CPU cores |
| `--max-jobs` | 4 | Cores per subprocess (MAX_JOBS environment variable) |

#### api_chains_main.py

| Argument | Default | Description |
|----------|---------|-------------|
| `--depth` | - | Call chain search depth (optional) |
| `--max-chains-per-func` | 5 | Maximum number of call chains per function |
| `--jobs` | CPU cores | Number of parallel jobs |

#### generate_harness_main.py

| Argument | Description |
|----------|-------------|
| `<line>` | Target code line number |
| `<json>` | JSON file path |
| `<chain_idx>` | Call chain index |
| `<source_file>` | Source file path |
| `--sanitize <driver_path> <error_json>` | Sanitization mode, fix compile/runtime errors |

## Core Concepts

### Call Chain Tracing

Uses BFS algorithm to trace upward from target uncovered functions to find complete API call chains reaching those functions. For example:

```
Uncovered line N in function foo()
    │
    ▼ BFS upward trace
bar() → baz() → API: TIFFOpen()
```

Each uncovered function generates at most `--max-chains-per-func` call chains; recommended value is 3-5.

### Selector Byte Mechanism

In multi-driver scenarios, prefix bytes are used to route to corresponding `LLVMFuzzerTestOneInput_X` functions:

```c
// entry.c
if (data[0] == SELECTOR_BYTE) {
    switch (data[1]) {
        case 0x01: return LLVMFuzzerTestOneInput_0(data + 2, size - 2);
        case 0x02: return LLVMFuzzerTestOneInput_1(data + 2, size - 2);
        // ...
    }
}
```

### Sanitization Mechanism

When driver compilation or runtime errors occur, the tool automatically invokes LLM for repair:

| Error Type | Max Retries | Description |
|------------|-------------|-------------|
| Compile errors | 3 | Syntax errors, linker errors, etc. |
| ASan runtime errors | 2 | Memory safety issues (heap-buffer-overflow, use-after-free, etc.) |
| UBSan runtime errors | 2 | Undefined behavior (integer-overflow, etc.) |
| **Total limit** | **5** | Maximum total sanitization attempts |

### Checkpoint Resume

Completed blocks are recorded in `progress.txt`:

```
# Format: block_idx:timestamp:status:message
0:1704067200:completed:full coverage
1:1704067240:completed:>=3 partial coverage
2:1704067280:driver_failed:exhausted indices
```

Resume from interruption using `--start-block` parameter.

### Token Monitoring

All LLM calls are logged to `token_usage.jsonl`:

```json
{"ts": 1704067200, "type": "harness", "model": "grok-4", "usage": {"prompt_tokens": 1500, "completion_tokens": 800, "total_tokens": 2300}}
```

## FAQ

### Q: Compilation fails with "libclang not found"

Ensure the libclang development package is installed:

```bash
# Ubuntu/Debian
sudo apt install libclang-dev clang

# macOS
brew install llvm
```

### Q: How to handle different source path mappings?

If paths in `target_source_file` and `coverage_source_file` differ, run path alignment first:

```bash
python3 align_lcov_paths.py
# lcov_info will be updated to output_dir/coverage_full_aligned.info
```

### Q: LLM API returns 403 error?

Check the API configuration in `harness_generator/llm_client.py` and `seed_generator/llm_client.py`:

```python
API_URL = "https://api.cxhao.com/v1/chat/completions"  # Your API endpoint
API_KEY = "sk-..."  # Your API key
Model = "grok-4-fast-reasoning"  # Or other supported models
```
