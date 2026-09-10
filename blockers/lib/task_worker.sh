#!/usr/bin/env bash
# task_worker.sh - Single task processor
# This script processes a single function's single API call chain, the basic unit of parallel execution
# Each worker instance runs in an isolated work directory to avoid concurrent conflicts

set -euo pipefail

# Capture interrupt signals to ensure child processes are cleaned up
CLEANUP_DONE=0
kill_descendants() {
    local parent_pid="$1"
    local children
    children=$(pgrep -P "$parent_pid" 2>/dev/null || true)
    if [[ -z "$children" ]]; then
        return 0
    fi
    for c in $children; do
        kill_descendants "$c"
        kill -TERM "$c" 2>/dev/null || true
    done
    sleep 1
    for c in $children; do
        kill -KILL "$c" 2>/dev/null || true
    done
}

cleanup() {
    local code=$?
    if [[ $CLEANUP_DONE -eq 1 ]]; then
        exit "$code"
    fi
    CLEANUP_DONE=1
    # Only clean up current worker's descendant processes
    kill_descendants "$$"
    exit "$code"
}

trap cleanup SIGINT SIGTERM

# Load all dependency modules
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"
source "${SCRIPT_DIR}/logging.sh"
source "${SCRIPT_DIR}/driver_matcher.sh"
source "${SCRIPT_DIR}/llm_executor.sh"

# ========== Argument Parsing ==========
usage() {
    cat << EOF
Usage: $0 --entry ENTRY_JSON --chain CHAIN_JSON --chain-index INDEX --mapping-file MAPPING \\
          --work-dir WORK_DIR --output-file OUTPUT [--skip-processed]

Required Arguments:
  --entry ENTRY_JSON        JSON entry for the function (base64 encoded) *
  --chain CHAIN_JSON        API call chain JSON (base64 encoded or "null") *
  --chain-index INDEX       Chain index number
  --mapping-file MAPPING    Path to function-driver mapping file
  --work-dir WORK_DIR       Unique working directory for this task
  --output-file OUTPUT      Path to final output JSON file

Optional Arguments:
  --entry-file FILE         Path to base64-encoded entry payload (preferred for large inputs)
  --chain-file FILE         Path to base64-encoded chain payload
  --skip-processed          Skip if already processed (checkpoint resume)

(* Either --entry/--chain or --entry-file/--chain-file must be provided.)

Environment Variables:
  All configuration from common.sh is inherited via environment
EOF
    exit 1
}

# Parse command line arguments
ENTRY_JSON=""
CHAIN_JSON=""
ENTRY_FILE=""
CHAIN_FILE=""
CHAIN_INDEX=""
MAPPING_FILE=""
WORK_DIR=""
OUTPUT_FILE=""
SKIP_PROCESSED=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --entry)
            ENTRY_JSON="$2"
            shift 2
            ;;
        --entry-file)
            ENTRY_FILE="$2"
            shift 2
            ;;
        --chain)
            CHAIN_JSON="$2"
            shift 2
            ;;
        --chain-file)
            CHAIN_FILE="$2"
            shift 2
            ;;
        --chain-index)
            CHAIN_INDEX="$2"
            shift 2
            ;;
        --mapping-file)
            MAPPING_FILE="$2"
            shift 2
            ;;
        --work-dir)
            WORK_DIR="$2"
            shift 2
            ;;
        --output-file)
            OUTPUT_FILE="$2"
            shift 2
            ;;
        --skip-processed)
            SKIP_PROCESSED=1
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage
            ;;
    esac
done

# Validate required arguments
if [[ -z "$ENTRY_JSON" && -z "$ENTRY_FILE" ]] || \
   [[ -z "$CHAIN_JSON" && -z "$CHAIN_FILE" ]] || \
   [[ -z "$CHAIN_INDEX" ]] || \
   [[ -z "$MAPPING_FILE" ]] || [[ -z "$WORK_DIR" ]] || [[ -z "$OUTPUT_FILE" ]]; then
    echo "ERROR: Missing required arguments" >&2
    usage
fi

# Prefer loading payload from file to avoid overly long arguments
if [[ -n "$ENTRY_FILE" ]]; then
    if [[ ! -r "$ENTRY_FILE" ]]; then
        echo "ERROR: Cannot read entry payload file: $ENTRY_FILE" >&2
        exit 1
    fi
    ENTRY_JSON=$(<"$ENTRY_FILE")
fi

if [[ -n "$CHAIN_FILE" ]]; then
    if [[ ! -r "$CHAIN_FILE" ]]; then
        echo "ERROR: Cannot read chain payload file: $CHAIN_FILE" >&2
        exit 1
    fi
    CHAIN_JSON=$(<"$CHAIN_FILE")
fi

# ========== Data Decoding and Preparation ==========

# Base64 decode entry and chain (if needed)
if echo "$ENTRY_JSON" | base64 -d >/dev/null 2>&1; then
    entry=$(echo "$ENTRY_JSON" | base64 -d)
else
    entry="$ENTRY_JSON"
fi

if [[ "$CHAIN_JSON" != "null" ]]; then
    if echo "$CHAIN_JSON" | base64 -d >/dev/null 2>&1; then
        chain_json_payload=$(echo "$CHAIN_JSON" | base64 -d)
    else
        chain_json_payload="$CHAIN_JSON"
    fi
else
    chain_json_payload="null"
fi

# Extract function information
fn=$(echo "$entry" | jq -r '(.function // .name // .func // "UNKNOWN_FUNCTION")')
src=$(echo "$entry" | jq -r '(.source // .source_path // .file // .path // empty)')
uncovered_json=$(echo "$entry" | jq -c '.uncovered_lines // []')

# ========== Checkpoint Resume Check ==========
if [[ $SKIP_PROCESSED -eq 1 ]]; then
    if is_already_processed "$fn" "$CHAIN_INDEX"; then
        log_stdout "INFO" "Task already processed, skipping: $fn (chain #$CHAIN_INDEX)"
        save_checkpoint "$fn" "$CHAIN_INDEX" "$OUTPUT_FILE" "skipped"
        exit 0
    fi
fi

# ========== Prepare Work Directory ==========
safe_mkdir "$WORK_DIR" || {
    log_stdout "ERROR" "Failed to create work directory: $WORK_DIR"
    exit 1
}

# Define work file paths
safe_fn=$(echo "$fn" | sed 's/[^a-zA-Z0-9_.-]/_/g')
prompt_file="${WORK_DIR}/prompt.txt"
raw_output_file="${WORK_DIR}/raw.json"
temp_result_file="${WORK_DIR}/result.json"

log_stdout "INFO" "Processing function: $fn (chain #$CHAIN_INDEX)"

# ========== Extract Driver Information ==========
if [[ "$chain_json_payload" == "null" ]]; then
    chain_display="(no API call chains provided)"
else
    chain_display=$(echo "$chain_json_payload" | jq -r '.' 2>/dev/null || echo "$chain_json_payload")
fi

include_dirs=""
matched_drivers=$(get_matched_drivers "$entry" "$chain_json_payload" "$MAPPING_FILE" "include_dirs")
api_chain_pretty="$chain_display"

# ========== Generate Prompt ==========
log_stdout "INFO" "Generating prompt for $fn (chain #$CHAIN_INDEX)"

# Use Python for template rendering
FUNCTION_NAME="$fn" \
SOURCE_PATH="${src:-<MISSING_SRC>}" \
UNCOVERED_LINES="$uncovered_json" \
API_CHAINS="$api_chain_pretty" \
MATCHED_DRIVERS="$matched_drivers" \
TEMPLATE_FILE="$PROMPT_TEMPLATE_FILE" \
OUTPUT_FILE="$prompt_file" \
python3 - <<'PY'
import os
from pathlib import Path

template_path = Path(os.environ["TEMPLATE_FILE"])
output_path = Path(os.environ["OUTPUT_FILE"])
content = template_path.read_text(encoding="utf-8")

replacements = {
    "<<FUNCTION_NAME>>": os.environ.get("FUNCTION_NAME", ""),
    "<<SOURCE_PATH>>": os.environ.get("SOURCE_PATH", ""),
    "<<UNCOVERED_LINES>>": os.environ.get("UNCOVERED_LINES", ""),
    "<<API_CHAINS>>": os.environ.get("API_CHAINS", ""),
    "<<MATCHED_DRIVERS>>": os.environ.get("MATCHED_DRIVERS", ""),
}

for placeholder, value in replacements.items():
    content = content.replace(placeholder, value)

output_path.write_text(content, encoding="utf-8")
PY

# ========== Call LLM ==========
if ! run_llm_with_cleanup "$prompt_file" "$raw_output_file" "$fn" "$include_dirs"; then
    log_stdout "WARN" "LLM CLI execution failed or timed out for $fn (chain #$CHAIN_INDEX)"
    log_message "WARN" "LLM execution failed: $fn (chain #$CHAIN_INDEX)"
    save_checkpoint "$fn" "$CHAIN_INDEX" "$OUTPUT_FILE" "failed"
    exit 1
fi

# ========== Record Token Consumption ==========
log_token_consumption "$fn" "$CHAIN_INDEX" "$raw_output_file"
log_message "INFO" "LLM execution succeeded: $fn (chain #$CHAIN_INDEX)"

# ========== Extract JSON Response ==========
extract_json_response "$raw_output_file" "$temp_result_file" "$fn" "${src:-}"

# ========== Validate and Save Results ==========
if jq -e . "$temp_result_file" >/dev/null 2>&1; then
    # Move result to final output location (atomic operation)
    mv -f "$temp_result_file" "$OUTPUT_FILE"
    log_stdout "INFO" "Successfully processed $fn (chain #$CHAIN_INDEX)"
    log_message "INFO" "Successfully processed: $fn (chain #$CHAIN_INDEX)"
    save_checkpoint "$fn" "$CHAIN_INDEX" "$OUTPUT_FILE" "success"
    exit 0
else
    log_stdout "ERROR" "Failed to produce valid JSON for $fn (chain #$CHAIN_INDEX)"
    log_message "ERROR" "JSON processing failed: $fn (chain #$CHAIN_INDEX)"
    save_checkpoint "$fn" "$CHAIN_INDEX" "$OUTPUT_FILE" "failed"
    exit 1
fi
