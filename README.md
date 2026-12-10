# ProteusFuzz

ProteusFuzz is a fuzzing framework for C/C++ libraries. It combines static knowledge-driven harness generation with runtime coverage feedback. When coverage reaches a plateau, the system diagnoses the blocker, selects seed or harness generation, validates the result, and continues fuzzing.

**This repository contains the code implementation for the following paper:**

**[Paper on IEEE Xplore - Document 11677698](https://ieeexplore.ieee.org/abstract/document/11677698)**

## Contents

- [1. Workflow and Components](#1-workflow-and-components)
- [2. Repository Structure](#2-repository-structure)
- [3. Environment and Installation](#3-environment-and-installation)
- [4. LLM Configuration](#4-llm-configuration)
- [5. Generate Initial Harnesses for a Library](#5-generate-initial-harnesses-for-a-library)
- [6. Configure Coverage Analysis and Generation](#6-configure-coverage-analysis-and-generation)
- [7. Run Adaptive Fuzzing](#7-run-adaptive-fuzzing)
- [8. Plateau Timing and MDG Modes](#8-plateau-timing-and-mdg-modes)
- [9. Binary Seed Generation with Kaitai](#9-binary-seed-generation-with-kaitai)
- [10. Outputs and Progress](#10-outputs-and-progress)
- [11. Citation and Attribution](#11-citation-and-attribution)

## 1. Workflow and Components

**Our workflow is illustrated below.** Click the diagram to open the original [workflow PDF](workflow.pdf).

[![Our ProteusFuzz workflow](img/proteusfuzz-workflow.png)](workflow.pdf)

```text
Library source / headers / documentation / consumer usage
    | Static extraction, knowledge comprehension, and API scheduling
Initial harnesses + initial corpus
    | Compilation, AFL++ fuzzing, and periodic coverage replay
Coverage plateau
    | Target selection, runtime tracing, and blocker diagnosis
    +-- seed: input or format constraints -> generate and validate a seed
    +-- harness: missing API capability or state -> generate and validate a driver
    +-- continue: collect more evidence or continue the current campaign
    | Install accepted artifacts and prepare the next round
Continue fuzzing within the time budget and round limit
```

| Component | Entry point or module |
| --- | --- |
| Initial static analysis, documentation comprehension, and harness generation | `PromeFuzz.py`, `src/`, `cli/` |
| Target information from LCOV and static metadata | `coverageAnalysis/run_pipeline.sh` |
| Coverage plateau detection | `coverageAnalysis/adaptive_trigger.py` |
| Diagnosis, remediation selection, validation, installation, and campaign control | `coverageAnalysis/adaptive_controller.py` |
| Seed and harness generation | `coverageAnalysis/generate_seed_main.py`, `coverageAnalysis/generate_harness_main.py` |
| KSY compilation and binary serialization | `coverageAnalysis/seed_generator/kaitai.py` |
| Optional batch blocker analysis | `blockers/` |

`blockers/` provides a separate batch classification workflow. Adaptive campaigns use the controller's built-in online diagnosis.

The controller integrates a target library through commands configured in JSON: build the fuzz target, replay coverage, collect a trace, and validate seeds and harnesses. Section 6 describes this interface.

## 2. Repository Structure

```text
ProteusFuzz/
├── README.md                     # Main usage guide
├── workflow.pdf                  # Our workflow diagram
├── img/proteusfuzz-workflow.png   # Workflow preview for this README
├── PromeFuzz.py                   # Initial analysis and generation CLI
├── PromeFuzz.md                   # Upstream framework documentation
├── config.template.toml          # Initial generation configuration
├── libraries.template.toml       # Library configuration reference
├── requirements.txt / pyproject.toml
├── Dockerfile / setup.sh / CMakeLists.txt
├── src/                          # Analysis, comprehension, scheduling, and generation
├── cli/                          # CLI subcommands
├── processor/                    # C/C++ and Rust processing tools
├── coverageAnalysis/             # Coverage pipeline and adaptive controller
│   ├── adaptive_config.example.json
│   ├── config.template.toml
│   └── tests/                    # Adaptive workflow tests
├── blockers/                     # Batch blocker analysis
├── database/
│   ├── <library>/                # Fetch/build scripts, lib.toml, and initial inputs
│   ├── utils/                    # Fuzzing, coverage replay, and crash collection
│   └── experiments/              # Upstream experiment utilities
├── docs/legacy/                  # Historical documentation
└── EXPORT_MANIFEST.json          # File inventory and checksums
```

The repository includes framework source, library build scripts, and initial inputs. Prepare the runtime environment and build target libraries using the steps below.

## 3. Environment and Installation

### 3.1 Runtime Requirements

Run the full testing workflow on Linux. On macOS or Windows, use a Linux Docker container for compilation, fuzzing, and coverage replay.

| Dependency | Purpose |
| --- | --- |
| Python 3.12+ | Main CLI, adaptive controller, and Python dependencies |
| Clang / LLVM and libclang | AST analysis, compilation, coverage instrumentation, and call graphs |
| `llvm-profdata`, `llvm-cov` | LLVM coverage processing; use versions matching the compiler |
| CMake, Make, C/C++ build tools, Bear | Build tools and compilation databases |
| AFL++ | Fuzzing engine; the Dockerfile uses v4.33c |
| LCOV, tmux | Coverage utilities and terminal sessions |
| Kaitai Struct compiler | KSY compilation, used with the Python runtime |

Some libraries require additional system packages listed in their `install_deps.sh`. Resource usage depends on library size, AST parallelism, and the number of fuzzing instances.

### 3.2 Docker

From the repository root:

```bash
docker build -t proteusfuzz:local .
docker run -it --name proteusfuzz-local --shm-size=16g proteusfuzz:local bash
```

The image uses `/promefuzz` as its working directory and installs dependencies, processing tools, and AFL++. The adaptive launcher uses `.venv/bin/python`. On first entering the container, run:

```bash
cd /promefuzz
apt-get update
apt-get install -y python3.12-venv lcov
python3.12 -m venv --system-site-packages .venv
source .venv/bin/activate
```

For Kaitai seed generation, also install the Kaitai Struct compiler and add it to `PATH`.

### 3.3 Native Linux Installation

The following example assumes an Ubuntu environment with Python 3.12 packages:

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake bear git autoconf automake libtool \
  clang llvm libclang-dev clang-format libomp-dev lcov tmux \
  python3.12 python3.12-dev python3.12-venv

python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
bash setup.sh
```

Install AFL++ separately and make `afl-fuzz`, `afl-clang-fast`, and `afl-clang-fast++` available. Some library build scripts use `AFLPP_PATH`. `setup.sh` clears and rebuilds the root `build/` directory.

## 4. LLM Configuration

### 4.1 Adaptive Diagnosis and Seed / Harness Generation

Set the following variables in the shell or container that runs the controller. This example uses Bash:

```bash
read -r -s -p 'PROTEUS_LLM_API_KEY: ' PROTEUS_LLM_API_KEY
echo
export PROTEUS_LLM_API_KEY
export PROTEUS_LLM_API_URL='https://YOUR_API_HOST/v1/chat/completions'
export PROTEUS_DIAGNOSTIC_MODEL='YOUR_DIAGNOSTIC_MODEL'
export PROTEUS_LLM_MODEL='YOUR_GENERATION_MODEL'
```

The service must support the Chat Completions request and response format. Use model names available from your provider.

| Variable | Purpose |
| --- | --- |
| `PROTEUS_LLM_API_KEY` | API key for diagnosis and generation |
| `PROTEUS_LLM_API_URL` | Adaptive API endpoint; overrides the controller JSON endpoint |
| `PROTEUS_DIAGNOSTIC_MODEL` | Diagnostic model; overrides `diagnostic_model` in JSON |
| `PROTEUS_LLM_MODEL` | Generation model; the controller can also populate it from `generation_model` |
| `CONFIG_FILE` | TOML configuration for coverage analysis and generation |

Check whether the variables are set:

```bash
python - <<'PY'
import os
print('API key configured:', bool(os.environ.get('PROTEUS_LLM_API_KEY')))
print('API URL configured:', bool(os.environ.get('PROTEUS_LLM_API_URL')))
PY
```

For Docker, set the variables inside the container or pass exported host variables with `docker exec -e VARIABLE_NAME ...`.

### 4.2 Initial Static Generation

`PromeFuzz.py` reads model settings from `[llm]` and the stage-specific fields in the root TOML configuration.

```bash
cp config.template.toml config.toml
python PromeFuzz.py configure --help
```

Fill in the endpoint, model names, embedding model, and key in your local `config.toml`. Adaptive generation uses the environment variables in Section 4.1.

## 5. Generate Initial Harnesses for a Library

### 5.1 Libraries in the Database

For a first-time `pugixml` setup, run the following from the repository root. If the source is already available, proceed to the relevant build step:

```bash
cd database/pugixml
bash fetch.sh
cd latest
bash build.sh normal
bash build.sh asan
bash build.sh cov
# Configure AFLPP_PATH for your AFL++ installation before this build.
bash build.sh aflpp
cd ../../..
```

To pin a source revision, pass a commit to the library's fetch script where supported. Install any additional dependencies listed in `install_deps.sh`.

Check the headers, `compile_commands_path`, documentation, consumer sources, build arguments, and output directory in `database/pugixml/latest/lib.toml`, then run:

```bash
source .venv/bin/activate
python PromeFuzz.py -F database/pugixml/latest/lib.toml preprocess
python PromeFuzz.py -F database/pugixml/latest/lib.toml comprehend
python PromeFuzz.py -F database/pugixml/latest/lib.toml generate
```

`comprehend` and `generate` call the model service. `-F` selects the library configuration, and `--config` selects the model and workflow configuration. A single-library configuration can omit `-L`; select a library name when using a multi-library configuration.

### 5.2 Adding a New Library

1. Create `database/<library>/` and provide fetch, dependency installation, and build scripts using an existing library as a reference.
2. Prepare normal, ASan, LLVM coverage, and AFL++ builds, along with a valid `compile_commands.json`.
3. Configure the library using `libraries.template.toml` and a similar library's `lib.toml`, then run initial analysis and generation.
4. Prepare an initial corpus, a compilable active driver, and a way to replay a single input file.
5. Connect coverage analysis and integration commands as described in Sections 6 and 7.

A library integration supplies build, coverage replay, trace collection, and artifact validation commands. The controller invokes them through its configuration.

## 6. Configure Coverage Analysis and Generation

The workflow uses three configuration layers:

| Configuration | Purpose |
| --- | --- |
| Root `config.toml` and library `lib.toml` | Initial static analysis and harness generation |
| `coverageAnalysis/config.toml`, or the TOML selected by `CONFIG_FILE` | Coverage analysis, driver / seed generation, example inputs, and entry routing |
| `adaptive_config.json` | Fuzzing lifecycle, plateau detection, diagnosis, validation, and installation |

### 6.1 Coverage Analysis TOML

```bash
cp coverageAnalysis/config.template.toml coverageAnalysis/config.toml
```

Configure these sections:

- `[general].output_dir`: analysis output directory.
- `[inputs]`: LCOV, preprocessor metadata (`meta/info/api`), Comprehender output, compilation database, and driver paths.
- `[file_mappings]`: source path mappings between static metadata and coverage reports.
- `[fuzzing_artifacts]`: existing drivers, harnesses, and seed directories.
- `[seed_generation]`: entry driver, example seed, and text / binary mode.
- `[next_round]`: generated artifacts and subsequent corpus directories.

Replay the corpus with an LLVM coverage build to produce LCOV, then run the analysis pipeline:

```bash
cd coverageAnalysis
export CONFIG_FILE="$PWD/config.toml"
bash run_pipeline.sh --target-selection dominator
cd ..
```

The pipeline aligns compilation database paths, extracts uncovered lines, matches function ranges, constructs API call chains, merges block information, and prepares LLM inputs. Use LCOV and static metadata from the same source revision.

### 6.2 Adaptive JSON and Integration Commands

```bash
mkdir -p runs/my-library
cp coverageAnalysis/adaptive_config.example.json runs/my-library/adaptive_config.json
```

Fill in paths, model names, and integration commands. Relative file paths in JSON are resolved against the JSON file's directory. Commands run in their configured working directories; absolute paths simplify initial setup.

| Field | Expected value |
| --- | --- |
| `prepare_fuzz_command` | Rebuild the next fuzz target from `active_harness` |
| `fuzz_command` | Run AFL++ in the foreground using `exec ...`, under controller process management |
| `coverage_refresh_command` / `coverage_lcov` | Replay the corpus and refresh LCOV; specify the output report |
| `pipeline_command` / `pipeline_workdir` | Select a target and refresh knowledge inputs; specify the working directory |
| `selected_target_json` / `knowledge_json` | Target selection and enriched target information produced by the pipeline |
| `trace_command` / `trace_json` | Collect runtime calls and observations from the active harness |
| `static_knowledge_json` | Optional additional static knowledge; the configured file must exist |
| `active_harness` | Active driver source read by the build command |
| `generation_workdir` / `generation_config_file` | Generation working directory and optional TOML path |
| `seed_validate_command` | Verify that a generated seed reaches the target with the active driver |
| `harness_validate_command` | Build a candidate driver and verify target coverage |
| `seed_queue_dir` / `harness_output_dir` | Installation directories for accepted seeds and drivers |
| `diagnosis_json` / `journal_jsonl` | Diagnosis and campaign records |
| `metadata_dependency_graph` / `mdg_mode` | Optional MDG configuration; see Section 8 |

Validation commands use placeholders such as `{seed}`, `{driver}`, `{target_file}`, and `{target_line}` as appropriate. Trace commands use `{trace}`. Return exit code 0 on success and a nonzero exit code on failure.

To disable MDG, set `mdg_mode=off` and remove the unused `metadata_dependency_graph` field. Configured knowledge, trace, and graph paths should point to files produced by their corresponding stages.

## 7. Run Adaptive Fuzzing

After preparing the configuration and inputs, run these commands from the repository root:

```bash
source .venv/bin/activate
export ADAPTIVE_CONFIG="$PWD/runs/my-library/adaptive_config.json"
export CONFIG_FILE="$PWD/coverageAnalysis/config.toml"
```

### 7.1 Check Inputs

```bash
bash coverageAnalysis/run_adaptive.sh campaign \
  --config "$ADAPTIVE_CONFIG" --check-only
```

`--check-only` reads the configuration and checks required files. Use the build command and API connectivity test to check compilation and model access.

### 7.2 Diagnose an Existing Target Once

```bash
bash coverageAnalysis/run_adaptive.sh resolve --config "$ADAPTIVE_CONFIG"
```

`resolve` uses existing coverage, target information, and trace data to run one diagnosis, followed by generation, validation, and installation as selected. It starts immediately without waiting for a plateau. Run one controller at a time for each working directory.

### 7.3 Fuzz Until One Plateau and Remediate Once

```bash
bash coverageAnalysis/run_adaptive.sh campaign \
  --config "$ADAPTIVE_CONFIG" --once
```

### 7.4 Run Multiple Rounds

```bash
bash coverageAnalysis/run_adaptive.sh campaign --config "$ADAPTIVE_CONFIG"
```

Use tmux for long-running sessions. Ctrl+C stops the fuzzing processes managed by the controller. The journal records round outcomes; configured preparation and fuzzing commands manage corpus merging and the next output directory.

`test_one_library_adaptive.sh` is a single-library test wrapper that runs `resolve` by default. Pass `--repo "$PWD"` when using it. Its API connectivity check sends a test request. Use `campaign` above for continuous multi-round execution.

## 8. Plateau Timing and MDG Modes

### 8.1 Configure the Plateau Window

Add these timing and budget fields to the complete controller JSON:

```json
{
  "plateau_minutes": 30,
  "min_runtime_minutes": 30,
  "poll_seconds": 60,
  "min_gain": 1,
  "budget_hours": 24,
  "max_rounds": 20
}
```

- `plateau_minutes`: time since the last coverage increase of at least `min_gain` before declaring a plateau.
- `min_runtime_minutes`: minimum runtime for the current round before a plateau can trigger.
- `poll_seconds`: interval between coverage checks; coverage replay also takes time.
- If coverage increases at minute 25, a 30-minute plateau window typically moves detection to around minute 55.
- The monitored metric is the number of covered source lines in LCOV.
- Timing resets each round. `resolve` diagnoses immediately. Installation follows successful generation and validation.

Adjust both `plateau_minutes` and `min_runtime_minutes` when setting trigger timing.

### 8.2 MDG Modes

```bash
# Diagnose from source API chains and current evidence with MDG disabled.
bash coverageAnalysis/run_adaptive.sh resolve --config "$ADAPTIVE_CONFIG" --mdg-mode off

# Use an existing state dependency graph.
bash coverageAnalysis/run_adaptive.sh resolve --config "$ADAPTIVE_CONFIG" \
  --mdg-mode file --mdg /absolute/path/to/mdg.json

# Supplement the configured graph with static-chain information.
bash coverageAnalysis/run_adaptive.sh resolve --config "$ADAPTIVE_CONFIG" --mdg-mode hybrid
```

API call chains describe relationships between functions, and API-entry nodes describe harness entry capabilities. Semantic preconditions such as object initialization require corresponding state evidence.

## 9. Binary Seed Generation with Kaitai

Kaitai-based binary seed generation is implemented in `coverageAnalysis/seed_generator/kaitai.py`. It uses the `kaitaistruct` Python runtime, PyYAML, and the Kaitai Struct compiler.

Configure the generation TOML:

```toml
[seed_generation]
seed_mode = "binary"
binary_mode = "kaitai"
kaitai_compiler = "auto"
kaitai_max_refinements = 4
entry_driver_path = "/absolute/path/to/entry_driver.c"
example_seed_path = "/absolute/path/to/valid-example.bin"
```

`auto` finds `ksc` or `kaitai-struct-compiler`; an absolute compiler path can also be used. `seed_mode="binary"` forces binary handling even when the sample is valid UTF-8. `binary_mode="hex"` selects direct hexadecimal generation.

The workflow infers a KSY, refines it with compiler feedback, parses the original sample, adjusts the schema for diagnostic constraints, compiles it, generates field values, serializes the payload, validates parsing, and prepends entry selector bytes. Outputs include the seed and its `.ksy`.

The serializer supports fixed-endian integers, fixed-size or field-sized bytes and strings, nested types, `repeat: expr`, and simple expressions. Every `seq` field requires an explicit `id`, including `contents` constants. Features such as `if`, `process`, `enum`, and `valid` require serializer extensions. Generated seeds are installed after parsing and target coverage validation.

## 10. Outputs and Progress

`adaptive_config.json` sets artifact locations: `seed_queue_dir` stores accepted seeds, `harness_output_dir` stores accepted drivers, and `diagnosis_json` stores the diagnosis. A run can be organized under `runs/<library>/`, with individual paths assigned through these fields.

For example, setting `seed_queue_dir` to `/data/cjson/corpus` installs accepted seeds there. The adaptive workflow creates artifact directories as needed.

| Artifact | Purpose |
| --- | --- |
| `diagnosis.json` | The seed / harness / continue decision and its evidence |
| `journal.jsonl` | Round outcomes, failure reasons, and artifact paths |
| `generation/` | Candidate drivers, seeds, and generation details |
| `corpus/` or `seed_queue_dir` | Accepted seed installation directory |
| `accepted_drivers/` or `harness_output_dir` | Accepted drivers and `.checks.json` records |
| `active_driver.c` / `.cpp` | Active driver source used by the build step |
| `coverage.info` | Coverage replay report |
| `afl-out/default/queue/` | AFL++ queue under the configured output directory; per-round layouts may use `rounds/<round>/afl-out/` |
| `fuzzer_stats` | AFL++ statistics, including `execs_done`, `corpus_count`, and `last_find` |

Use the `generated` and `installed` paths in controller output to locate candidates and accepted files. Check the journal, `.checks.json`, and the next AFL++ queue for validation results, imported inputs, and coverage changes.

`No new instrumentation output` means that the initial input adds no new coverage. For redirected or non-TTY AFL++ runs, monitor execution counters in `fuzzer_stats` to track progress.

## 11. Citation and Attribution

When using or citing this project, cite the corresponding paper and retain upstream and third-party attribution:

- **Project paper:** [IEEE Xplore - Document 11677698](https://ieeexplore.ieee.org/abstract/document/11677698). Use the page's citation export for the authors, title, venue, year, and DOI.
- **Base framework:** [PromeFuzz](https://github.com/pvz122/PromeFuzz). Several modules, script names, and experiment utilities originate from this framework.
- Third-party license notices are included in the corresponding source files.
