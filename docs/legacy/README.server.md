> 历史文档：这是整理前服务器主 README 的脱敏副本。路径、命令和配置方式可能过时；当前使用入口见 [主 README](../../README.md)。

<div align="center">

# ProteusFuzz

**Adaptive Closed-Loop Fuzzing System: Continuous Diagnosis and Repair of Fuzzer Blockers**

[![Python](https://img.shields.io/badge/Python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![AFL++](https://img.shields.io/badge/Fuzzer-AFL++-orange.svg)](https://github.com/AFLplusplus/AFLplusplus)

</div>

---

## 📖 Project Overview

**ProteusFuzz** is an adaptive closed-loop fuzzing system built on the [PromeFuzz](https://github.com/pvz122/PromeFuzz) framework, focusing on continuous diagnosis and repair of runtime Fuzzer Blockers to improve code coverage and vulnerability discovery.

The newly added coverage plateau trigger, Kaitai binary seed path, and
dominator target selection have entry points and configuration examples in
[CoverageAnalysis](coverageAnalysis/README.md#added-adaptive-workflows).

### Core Innovations

Unlike traditional one-shot LLM generation approaches, ProteusFuzz employs a **closed-loop feedback mechanism** combining the following key technologies:

- **🔍 Fine-grained Static Knowledge Extraction**: Extract structured knowledge from source code, documentation, and API usage patterns
- **🔄 Dynamic Fuzzing Feedback**: Real-time analysis of coverage data to identify uncovered code paths
- **🎯 Targeted Repair Strategies**: Precise repairs based on empirical taxonomy (seed-related vs harness-related)
- **🧬 Format-Compatible Seed Synthesis**: Generate high-quality test seeds conforming to input format constraints
- **🛠️ State-Aware Harness Optimization**: Dynamically adjust fuzzing harnesses based on program state

### Empirical Taxonomy

ProteusFuzz establishes a systematic Blocker classification system:

| Type | Description | Repair Strategy |
|------|-------------|-----------------|
| **Seed-related** | Insufficient or format-mismatched seed inputs | Generate format-compatible new seeds |
| **Harness-related** | Harness logic defects or state initialization issues | Optimize harness program logic |
| **Mixed** | Both seed and harness issues present | Collaborative optimization of both |
| **Uncertain** | Requires further analysis | Manual intervention or deep diagnosis |

---

## 🏗️ System Architecture

ProteusFuzz consists of three core components forming a complete closed-loop feedback system:

```
┌─────────────────────────────────────────────────────────────────┐
│                    ProteusFuzz Closed-Loop System                │
└─────────────────────────────────────────────────────────────────┘

┌──────────────┐      ┌──────────────────┐      ┌─────────────────┐
│  PromeFuzz   │ ───▶ │ CoverageAnalysis │ ───▶ │    Blockers     │
│  Initial Gen │      │  Coverage Analyze│      │ Smart Diagnosis │
└──────────────┘      └──────────────────┘      └─────────────────┘
       │                       │                         │
       │                       ▼                         ▼
       │              ┌──────────────────┐      ┌─────────────────┐
       │              │ Uncovered Code   │      │ Blocker Classify│
       │              │ API Chain Trace  │      │ Repair Strategy │
       │              └──────────────────┘      └─────────────────┘
       │                       │                         │
       │                       ▼                         │
       │              ┌──────────────────┐              │
       └─────────────▶│ Harness/Seed Gen │◀─────────────┘
                      │ Verify & Optimize│
                      └──────────────────┘
                               │
                               ▼
                      ┌──────────────────┐
                      │  New Fuzzing     │
                      │  Coverage Boost  │
                      └──────────────────┘
```

### Component Description

1. **PromeFuzz**: Knowledge-driven initial fuzzing harness generation framework
   - Preprocessing: Extract API signatures, call graphs, type dependencies
   - Comprehension: Use LLM to extract semantic knowledge from documentation
   - Generation: Generate initial fuzzing harnesses
   - Analysis: Intelligent classification of crashes

2. **CoverageAnalysis**: Coverage-driven automated toolchain
   - Extract uncovered code from LCOV reports
   - Trace API call chains using BFS algorithm
   - Automatically generate targeted harnesses and seeds
   - Compile and runtime verification (with auto-repair)

3. **Blockers**: LLM-based parallel diagnosis system
   - Analyze source code and call chains of uncovered functions
   - Diagnose blocker root causes (seed/harness/mixed/uncertain)
   - Generate actionable repair recommendations
   - Support checkpoint resumption and parallel processing

---

## 📋 Prerequisites

### System Requirements

| Component | Version Requirement | Notes |
|-----------|---------------------|-------|
| **Operating System** | Linux (Ubuntu 20.04+ recommended) | Must support AFL++ and LLVM |
| **Python** | ≥ 3.12 | PromeFuzz core dependency |
| **Clang/LLVM** | ≥ 14.0 | Code analysis and coverage collection |
| **AFL++** | ≥ 4.0c | Fuzzing engine |
| **Memory** | ≥ 16GB | AST parsing requires substantial memory |
| **Storage** | ≥ 50GB | Coverage reports, harnesses, and seeds |

---

## 🚀 Quick Start

> [!IMPORTANT]
> Before using ProteusFuzz, ensure you have completed the following preparations:
> 1. Complete the initial fuzzing process using PromeFuzz
> 2. Generate coverage reports and crash reports
> 3. Configure LLM API
>
> For detailed PromeFuzz usage guide, refer to: [PromeFuzz.md](./PromeFuzz.md) or [PromeFuzz Repository](https://github.com/pvz122/PromeFuzz)

Below, we demonstrate the end-to-end workflow through a complete example using **pugixml**.

### Step 1: Obtain Source Information for Uncovered Code

#### 1.1 Build Target Library

First, build all necessary versions of the target library (normal, ASan, GCov, Coverage, AFL++):

```bash
cd database/pugixml/

# get source code
./fetch.sh

# Build all library versions
cd latest

./build.sh normal && \
./build.sh asan && \
./build.sh gcov && \
./build.sh cov && \
AFLPP_PATH=/usr/local/bin ./build.sh aflpp

# Build main harness (skip if already built)
cd out/fuzz_driver
./build_aflpp_synthesized_driver.sh && \
./build_gcov_synthesized_driver.sh && \
./build_cov_synthesized_driver.sh
```

#### 1.2 Collect Coverage Data

Configure and execute coverage collection:

```bash
cd database/utils

# Configure fuzz.toml
# Modify out_base_path to the output path from previous fuzz configuration
# Example: out_base_path = "../pugixml/latest/fuzz"

# Collect coverage
./cov.py -p pugixml -v latest -fi promefuzz --pool-size=16
```

#### 1.3 Generate Coverage Report

Configure and execute the `generate_coverage.sh` script:

```bash
# Edit generate_coverage.sh, modify the following fields (usually just replace library name)
# BASE_DIR="/root/cov_fuzz/database/pugixml/latest"
# UTILS_DIR="/root/cov_fuzz/database/utils/pugixml/latest"

./generate_coverage.sh
```

**Output Files**:
- `$COV_DIR/coverage_full.info`: LCOV format coverage report
- `$COV_DIR/coverage_summary.json`: JSON format coverage summary

#### 1.4 Extract Uncovered Code Information

Configure and execute the `update_toml_paths.py` script to generate file path mappings:

```bash
cd database/utils

# Edit update_toml_paths.py, configure the following paths
```

```python
CONFIG = {
    # Coverage statistics JSON file path (generated by generate_coverage.sh)
    "coverage_json_path": "/root/cov_fuzz/database/utils/pugixml/latest/cov/coverage_summary.json",

    # Preprocessor-generated meta.json file path
    "meta_json_path": "/root/cov_fuzz/database/pugixml/latest/out/preprocessor/meta.json",

    # Output path mapping JSON file
    "output_json_path": "/root/cov_fuzz/coverageAnalysis/pugixml/file_mappings.json"
}
```

```bash
# Execute script
python update_toml_paths.py
```

**Output**: Generate path mappings required for the `[file_mappings]` section in `coverageAnalysis/config.toml`.

---

### Step 2: Collect and Process Uncovered Code Information

This step collects and generates processed uncovered code information, i.e., the **Blockers** information we focus on.

```bash
cd coverageAnalysis

# Configure config.toml (copy from template and edit)
cp config.template.toml config.toml
vim config.toml  # Configure parameters according to comments

# Build hybrid corpus (merge seeds from different sources)
python hybrid_builder.py
# Execute complete coverage analysis pipeline (6 steps)
./run_pipeline.sh
```

**Pipeline Steps**:
1. Fix `compile_commands.json` paths
2. Extract uncovered lines from LCOV
3. Get function line number ranges
4. Trace API call chains (BFS algorithm)
5. Integrate function block information
6. Generate LLM input data

**Output**: `get_info_for_LLM.json` - Contains detailed information for all uncovered code blocks

> [!TIP]
> For detailed operation guide and configuration instructions, refer to: [coverageAnalysis/README.md](./coverageAnalysis/README.md)

---

### Step 3: Blockers Intelligent Analysis (Optional but Recommended)

This step uses LLM to perform root cause analysis and classification of blockers, providing guidance for subsequent harness and seed generation.

> [!NOTE]
> **Prerequisites**: Ensure Claude Code or other LLM CLI tools are installed and configured.
> - Claude Code installation: https://code.claude.com/docs
> - After configuration, the `claude` command should be directly runnable

#### 3.1 Configure Blockers Analysis

```bash
cd blockers

# Edit lib/common.sh, configure the following paths
vim lib/common.sh
```

**Key Configuration Items**:
```bash
SRC_ROOT="/root/cov_fuzz/database/pugixml/latest/code"  # Source code root directory
INFO_JSON="/root/cov_fuzz/coverageAnalysis/pugixml/get_info_for_LLM.json"  # Input data
OUT_DIR="./pugixml_uncovered_results_CLI"  # Output directory
FINAL_OUT="./pugixml_uncovered_analysis.json" # Final merged output
LLM_SERVICE="claude"  # LLM service (claude/qwen/codex)
```

#### 3.2 Execute Parallel Analysis

```bash
# Use default configuration (all CPU cores)
./analyze_uncovered_parallel.sh

# Specify number of parallel tasks
./analyze_uncovered_parallel.sh --jobs 8

# Disable checkpoint resumption (reprocess all tasks)
./analyze_uncovered_parallel.sh --no-resume

# Fast mode (disable logging and checkpoints)
./analyze_uncovered_parallel.sh --no-checkpoint --no-logging
```

#### 3.3 Result Classification

After analysis completes, classify the generated JSON results by decision type:

```bash
# Move JSON reports to unified directory
python move_json_reports.py \
    -s pugixml_uncovered_results_CLI \
    -d pugixml_uncovered_results_CLI_all_json

# Execute classification (configure paths in cli_decision_classification.py first)
python cli_decision_classification.py
```

**Classification Results**:
- `seed/`: Seed-related issues
- `driver/`: Harness-related issues
- `both/`: Mixed issues
- `uncertain/`: Requires further analysis

> [!TIP]
> For detailed configuration and usage instructions, refer to: [blockers/README.md](./blockers/README.md)

---

### Step 4: Harness and Seed Generation (Without Step 3)

If you skipped the Blockers analysis step, use this method to generate harnesses and seeds.

#### 4.1 Configure LLM API

```bash
cd coverageAnalysis

# Configure LLM for seed generation
vim seed_generator/llm_client.py
# Set: api_url, api_key, model

# Configure LLM for harness generation
vim harness_generator/llm_client.py
# Set: api_url, api_key, model
```

#### 4.2 Execute Generation

```bash
# Generate seeds
python coverage_monitor.py seed

# Generate harnesses
python coverage_monitor.py harness
```

> [!TIP]
> Recommended to run scripts in a tmux session, as execution may take considerable time:
> ```bash
> tmux new -s proteus-gen
> python coverage_monitor.py seed
> # Ctrl+B, D to detach session
> ```

---

### Step 5: Harness and Seed Generation (With Step 3)

If you have completed Blockers analysis, use this method to leverage analysis results for enhanced generation.

#### 5.1 Prepare Configuration Files

```bash
cd coverageAnalysis

# Copy configuration file to testcli directory
cp config.toml testcli/config.toml
cd testcli

# Configure [uncovered_context] section in config.toml
vim config.toml
# Configure according to comments in file, usually just replace library name
```

#### 5.2 Configure LLM API

```bash
# Configure LLM for seed generation
vim seed_generator/llm_client.py
# Set: api_url, api_key, model

# Configure LLM for harness generation
vim harness_generator/llm_client.py
# Set: api_url, api_key, model
```

#### 5.3 Execute Generation

```bash
# Generate seeds (leveraging Blockers analysis results)
python coverage_monitor.py seed

# Generate harnesses (leveraging Blockers analysis results)
python coverage_monitor.py harness
```

> [!NOTE]
> Using Blockers analysis results enables:
> - Targeted generation of format-compliant seeds
> - Optimized harness logic to avoid known issues
> - Improved effectiveness of generated harnesses and seeds

---

### Step 6: Harness Verification and Secondary Collection

This step rigorously verifies generated harnesses to ensure their quality and effectiveness.

#### Verification Objectives

1. **Coverage Verification**: Confirm harnesses can cover target code lines
2. **Validity Verification**: Detect and filter harnesses with serious defects
3. **Stability Verification**: Avoid harnesses that prevent normal fuzzing execution

#### Execute Verification

```bash
cd coverageAnalysis

# Execute short-term fuzzing verification with 16 parallel processes
./run_short_fuzzing.sh -p 16
```

> [!TIP]
> Recommended to run in a tmux session, verification may take considerable time:
> ```bash
> tmux new -s proteus-verify
> ./run_short_fuzzing.sh -p 16
> ```

**Verification Process**:
- Execute short-term fuzzing for each harness (typically a few minutes)
- Detect compilation errors, runtime errors (ASan/UBSan)
- Verify coverage meets expectations
- Automatically filter invalid harnesses

---

### Step 7: Seed and Harness Collection

Collect verified high-value seeds and harnesses, preparing for a new round of fuzzing.

#### 7.1 Collect Seeds

```bash
cd coverageAnalysis

# Collect generated high-value seeds
python collect_seeds.py

# Collect and fix seeds (auto-fix format issues)
python collect_and_fix_seeds.py -y
```

#### 7.2 Collect Harnesses

```bash
# Move high-value harnesses to fuzz_driver directory
python move_drivers.py
# Harnesses will be copied to: database/pugixml/latest/out/fuzz_driver/
```

#### 7.3 Generate Hybrid Corpus

```bash
# Collect and mix seeds:
# - Newly generated high-value seeds
# - Trimmed corpus from first round of fuzzing
python collect_both.py -y
```

**Output**: Initial corpus for new round of fuzzing
- Example path: `database/pugixml/seed_both/`

---

### Step 8: Execute New Round of Fuzzing

Execute a new round of fuzzing using optimized harnesses and seeds.

#### 8.1 Compile Harnesses

```bash
cd database/pugixml/latest/out/fuzz_driver

# Merge all harnesses into single harness
./synthesize_into_one

# Build all harness versions
./build_aflpp_synthesized_driver.sh && \
./build_gcov_synthesized_driver.sh && \
./build_cov_synthesized_driver.sh
```

#### 8.2 Configure Fuzzing

Edit `database/utils/fuzz.toml` to configure new round of fuzzing parameters:

```toml
# Input seed directory (use hybrid corpus)
in_path = "/root/cov_fuzz/database/pugixml/seed_both"

# Output directory (must differ from previous fuzzing path)
out_base_path = "/root/cov_fuzz/database/pugixml/latest/fuzz_both"
```

#### 8.3 Rename Old Directory

```bash
# Rename previous coverage directory to avoid conflicts
cd database/utils
mv pugixml pugixml_raw
```

#### 8.4 Start Fuzzing

```bash
cd database/utils

# Start AFL++ fuzzing (4 parallel instances, 24 hours), can set to other durations like 12 hours
./fuzz.py -p pugixml -v latest -fi promefuzz
```

**Monitor Fuzzing**:
```bash
# Connect to tmux session to view progress
tmux a -t fuzz-aflpp
```

**Output Directories**:
- `database/pugixml/latest/fuzz_both/out_promefuzz_24_0/`
- `database/pugixml/latest/fuzz_both/out_promefuzz_24_1/`
- `database/pugixml/latest/fuzz_both/out_promefuzz_24_2/`
- `database/pugixml/latest/fuzz_both/out_promefuzz_24_3/`

---

### Step 9: Collect Coverage Reports

After fuzzing completes, collect and analyze coverage data.

#### Using LLVM Coverage

```bash
cd database/utils

# Collect LLVM coverage (recommended)
./cov.py -p pugixml -v latest -fi promefuzz --pool-size=16
```

#### Using GCov

```bash
# Or use GCov to collect coverage
./gcov.py -p pugixml -v latest -fi promefuzz --pool-size=16
```

**Output Directory**: `database/utils/pugixml/latest/`

**Output Files**:
- `cov-*.json` / `gcov-*.json`: Detailed line and branch coverage

---

### Step 10: Collect and Analyze Crash Reports

Collect crashes discovered during fuzzing and perform intelligent analysis.

#### 10.1 Collect Crashes

```bash
cd database/utils

# Collect all crashes
./crash.py -p pugixml -v latest -fi promefuzz
```

**Output Directory**: `database/pugixml/latest/crashes/`

**Output Files**:
- `*.input`: Input files that triggered crashes
- `*.log`: ASan/UBSan stack traces and error information

#### 10.2 Analyze Crashes

Use PromeFuzz's crash analyzer to intelligently classify crashes:

```bash
cd ../..

# Analyze all crash logs
./PromeFuzz.py -F database/pugixml/latest/lib.toml \
    analyze database/pugixml/latest/crashes/*.log \
    -O database/pugixml/latest/reports_both
```

**Output Directory**: `database/pugixml/latest/reports_both/`

**Report Naming Convention**:
- `TP-{crash_type}@{location}.md`: True Positive - Potential real vulnerability
- `FP-{crash_type}@{location}.md`: False Positive - Caused by API misuse
- `UN-{crash_type}@{location}.md`: Unclassified - Requires further analysis

---

## 📚 Related Documentation

- **[PromeFuzz.md](./PromeFuzz.md)**: Detailed PromeFuzz framework usage guide
- **[coverageAnalysis/README.md](./coverageAnalysis/README.md)**: Coverage analysis toolchain documentation
- **[blockers/README.md](./blockers/README.md)**: Blockers analysis system documentation
- **[database/utils/README.md](./database/utils/README.md)**: Utility tools usage instructions

---

<div align="center">

**[⬆ Back to Top](#proteusfuzz)**

</div>
