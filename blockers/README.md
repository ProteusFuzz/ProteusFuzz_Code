# ProteusFuzz Blockers

> An LLM-based parallel coverage gap analysis system for post-processing and intelligent diagnosis of fuzzing results.

## Overview

ProteusFuzz Blockers is an intelligent analysis tool designed to analyze uncovered code in fuzzing campaigns. By leveraging Large Language Models (LLMs) to examine source code, API call chains, and existing drivers of uncovered functions, it automatically diagnoses root causes of coverage gaps and classifies blocker types into `seed` (seed-related issues), `driver` (driver-related issues), `both` (mixed issues), or `uncertain` (insufficient evidence).

## Requirements

| Dependency | Version | Purpose |
|------------|---------|---------|
| **Bash** | 4.0+ | Script execution environment |
| **Python** | 3.6+ | JSON extraction and template rendering |
| **jq** | 1.5+ | JSON data processing |
| **GNU Parallel** | Latest (optional) | Parallel task scheduling |
| **LLM CLI** | - | Claude/Qwen/Codex (any one) |

### LLM Service Configuration

Before running the blockers analysis, ensure that an LLM CLI tool such as Claude Code or Codex is installed and properly configured. Claude is recommended. For configuration details, refer to the official documentation at https://code.claude.com/docs. Complete authentication or API key setup so the `claude` CLI runs directly.

## Quick Start

### Core Configuration File

All configuration options are centralized in `lib/common.sh` and support environment variable overrides.

### Path Configuration

| Option | Default | Description |
|--------|---------|-------------|
| `SRC_ROOT` | `/root/cov_fuzz/database/pugixml/latest/code` | Source code root directory |
| `INFO_JSON` | `/root/cov_fuzz/coverageAnalysis/pugixml/get_info_for_LLM.json` | Input data file |
| `OUT_DIR` | `./pugixml_uncovered_results_CLI` | Output directory |
| `FINAL_OUT` | `./pugixml_uncovered_analysis.json` | Final merged output |

### Usage Examples

```bash
# Basic run: use default configuration (all CPU cores)
./analyze_uncovered_parallel.sh

# Specify parallel job count
./analyze_uncovered_parallel.sh --jobs 8

# Disable resume (reprocess all tasks)
./analyze_uncovered_parallel.sh --no-resume

# Fast mode (disable logging and checkpointing)
./analyze_uncovered_parallel.sh --no-checkpoint --no-logging

# Use a different LLM service
LLM_SERVICE=qwen ./analyze_uncovered_parallel.sh --jobs 4
```

### Result Classification

After analysis completes, classify the generated JSON results by decision type. First configure the source and target directories in `cli_decision_classification.py`:

```bash
python move_json_reports.py -s pugixml_uncovered_results_CLI -d pugixml_uncovered_results_CLI_all_json
python cli_decision_classification.py
```

## Architecture

```
blockers/
├── analyze_uncovered_parallel.sh   # Main coordinator (task scheduling)
├── task_wrapper.sh                  # Task wrapper (process management)
├── kill_all.sh                      # Emergency cleanup script
├── cli_decision_classification.py   # Result classification tool
└── lib/
    ├── common.sh                    # Centralized configuration ⭐
    ├── logging.sh                   # Logging and checkpointing
    ├── driver_matcher.sh            # Driver matching and extraction
    ├── llm_executor.sh              # LLM invocation and response parsing
    └── task_worker.sh               # Single task processor
```

### Workflow Diagram

```mermaid
flowchart TD
    A[analyze_uncovered_parallel.sh<br/>Main Coordinator] --> B[Parse Input JSON]
    B --> C[Build Function→Driver Mapping]
    C --> D[Generate Task List]

    D --> E[GNU Parallel / xargs -P<br/>Parallel Scheduler]
    E --> F1[task_wrapper.sh #1]
    E --> F2[task_wrapper.sh #2]
    E --> F3[task_wrapper.sh #N]

    F1 --> G[task_worker.sh<br/>Single Task Processor]
    G --> H[driver_matcher.sh<br/>Match Driver]
    G --> I[Generate Prompt]
    I --> J[llm_executor.sh<br/>Invoke LLM]
    J --> K[logging.sh<br/>Record Checkpoint]

    K --> L[Result Aggregation]
    L --> M[cli_decision_classification.py<br/>Result Classification]
```

## Configuration

### Core Configuration File

All configuration options are centralized in `lib/common.sh` and support environment variable overrides.

### Path Configuration

| Option | Default | Description |
|--------|---------|-------------|
| `SRC_ROOT` | `/root/cov_fuzz/database/pugixml/latest/code` | Source code root directory |
| `INFO_JSON` | `/root/cov_fuzz/coverageAnalysis/pugixml/get_info_for_LLM.json` | Input data file |
| `OUT_DIR` | `./pugixml_uncovered_results_CLI` | Output directory |
| `FINAL_OUT` | `./pugixml_uncovered_analysis.json` | Final merged output |

### LLM Service Configuration

| Option | Default | Description |
|--------|---------|-------------|
| `LLM_SERVICE` | `claude` | LLM service selection (`claude`/`qwen`/`codex`) |
| `CLAUDE_MODEL` | `claude-haiku-4-5-20251001` | Claude model name |
| `QWEN_MODEL` | `qwen3-coder-plus` | Qwen model name |

### Execution Control

| Option | Default | Description |
|--------|---------|-------------|
| `MAX_JOBS` | `$(nproc)` | Maximum parallel tasks |
| `ENABLE_CHECKPOINT` | `1` | Resume-from-checkpoint switch |
| `ENABLE_LOGGING` | `1` | Logging switch |

### Command-Line Arguments

| Argument | Description |
|----------|-------------|
| `--jobs N` | Set maximum number of parallel tasks |
| `--no-resume` | Disable resume from checkpoint |
| `--no-checkpoint` | Disable checkpoint functionality |
| `--no-logging` | Disable logging |
| `-h, --help` | Display help information |

### Environment Variable Override Example

```bash
# Temporarily override configuration
export SRC_ROOT="/path/to/source"
export INFO_JSON="/path/to/input.json"
export LLM_SERVICE="qwen"
export MAX_JOBS=16

# Execute script
./analyze_uncovered_parallel.sh
```

## Input Data Format

The input JSON file is generated from previous pipeline steps, for example:
`/root/cov_fuzz/coverageAnalysis/pugixml/get_info_for_LLM.json`

## Output Format

Each task's analysis result is output as JSON:

```json
{
  "decision": "seed | driver | both | uncertain",
  "blocker_type": "Specific blocker type",
  "reason": "Technical explanation",
  "recommendations": [
    "Actionable fix recommendation 1",
    "Actionable fix recommendation 2"
  ]
}
```

### Decision Types

| Decision | Meaning | Remedy Direction |
|----------|---------|------------------|
| `seed` | Caused by insufficient seed input | Optimize input generation/mutation strategy |
| `driver` | Caused by driver logic defects | Modify driver program |
| `both` | Issues with both seed and driver | Optimize both simultaneously |
| `uncertain` | Insufficient evidence | Requires further manual analysis |

## Logging & Debugging

### Log File Locations

```
logs/
├── execution.log           # Execution log
├── token_stats.log         # Token consumption statistics
└── checkpoints/
    └── progress.json       # Progress checkpoint
```

### Emergency Cleanup

To forcefully terminate all residual processes:

```bash
./kill_all.sh
```

## Error Handling

| Error Type | Handling Strategy |
|------------|-------------------|
| `json_extraction_failed` | Create error response with `decision=uncertain` |
| `execution_timeout` | Create timeout response with `decision=uncertain` |
| `driver_not_found` | Log WARN, continue execution |
| `task_failure` | Retry up to 2 times (3 total attempts), log to `failed_chains.json` on final failure |
