#!/usr/bin/env bash
# common.sh - Shared configuration and utility functions library
# This script provides global configuration, environment variables, and common utility functions

# Path configuration (modify this)
: "${SRC_ROOT:=/root/cov_fuzz/database/pugixml/latest/code}" # Source code root directory
: "${INFO_JSON:=/root/cov_fuzz/coverageAnalysis/pugixml/get_info_for_LLM.json}" # Input JSON file
: "${OUT_DIR:=./pugixml_uncovered_results_CLI}" # Output directory
: "${FINAL_OUT:=./pugixml_uncovered_analysis.json}" # Final merged output
: "${PROMPT_TEMPLATE_FILE:=/tmp/qwen_prompt_template}"

# This variable is deprecated and kept only for backward compatibility
: "${MAX_DRIVER_EXAMPLES:=2}"  # DEPRECATED - no longer used

# ========== LLM Service Configuration ==========
: "${LLM_SERVICE:=claude}"  # Options: "claude", "qwen" or "codex"

# Claude CLI configuration
: "${CLAUDE_CMD:=claude}"
: "${CLAUDE_MODEL:=claude-haiku-4-5-20251001}" # Claude model name
: "${CLAUDE_ADD_DIR:=/root/cov_fuzz/database/pugixml/latest/code}"

# Qwen CLI configuration
: "${QWEN_CMD:=qwen}"
: "${QWEN_MODEL:=qwen3-coder-plus}" # Qwen model name

# Codex CLI configuration
: "${CODEX_CMD:=codex}"

# ========== Environment Variable Configuration ==========
# API configuration (only used when LLM_SERVICE="claude")
export ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-}"
export ANTHROPIC_AUTH_TOKEN="${ANTHROPIC_AUTH_TOKEN:-}"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="${CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:-true}"
export API_TIMEOUT_MS="${API_TIMEOUT_MS:-3000000}"

# Codex configuration (only used when LLM_SERVICE="codex")
export OPENAI_API_KEY="${OPENAI_API_KEY:-}"

# ========== Logging and Checkpoint Configuration ==========
if [[ "$OUT_DIR" == */* ]]; then
    _out_parent="${OUT_DIR%/*}"
    [[ -z "$_out_parent" ]] && _out_parent="."
else
    _out_parent="."
fi

: "${LOG_DIR:=${_out_parent}/logs}"
: "${STATS_LOG:=$LOG_DIR/token_stats.log}"
: "${EXECUTION_LOG:=$LOG_DIR/execution.log}"
: "${CHECKPOINT_DIR:=$LOG_DIR/checkpoints}"
: "${CHECKPOINT_FILE:=$CHECKPOINT_DIR/progress.json}"
: "${ENABLE_CHECKPOINT:=1}"
: "${ENABLE_LOGGING:=1}"

# ========== Parallel Execution Configuration ==========
: "${MAX_JOBS:=$(nproc)}"  # Default to all CPU cores

# ========== Utility Functions ==========

# Safe directory creation (avoids race conditions)
safe_mkdir() {
    local dir="$1"
    if [[ ! -d "$dir" ]]; then
        mkdir -p "$dir" 2>/dev/null || {
            # Check if another process has already created the directory
            if [[ ! -d "$dir" ]]; then
                echo "ERROR: Failed to create directory: $dir" >&2
                return 1
            fi
        }
    fi
    return 0
}

# Get unique temporary directory (for parallel execution isolation)
get_unique_temp_dir() {
    local base_name="${1:-temp}"
    local temp_dir
    temp_dir=$(mktemp -d "${OUT_DIR}/${base_name}.XXXXXX")
    echo "$temp_dir"
}

# Timestamp function
get_timestamp() {
    date '+%Y-%m-%d %H:%M:%S'
}

# Simple logging function (no file I/O dependency, can be called by parallel tasks)
log_stdout() {
    local level="$1"
    local message="$2"
    echo "[$(get_timestamp)] [$level] $message"
}

# Verify required tools
check_required_tools() {
    local missing=()
    for tool in jq python3 timeout flock; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            missing+=("$tool")
        fi
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        echo "ERROR: Missing required tools: ${missing[*]}" >&2
        return 1
    fi

    return 0
}

# Export all configurations and functions for use by child scripts
export SRC_ROOT INFO_JSON OUT_DIR FINAL_OUT PROMPT_TEMPLATE_FILE
export MAX_DRIVER_EXAMPLES
export LLM_SERVICE CLAUDE_CMD CLAUDE_MODEL CLAUDE_ADD_DIR QWEN_CMD QWEN_MODEL CODEX_CMD
export LOG_DIR STATS_LOG EXECUTION_LOG CHECKPOINT_DIR CHECKPOINT_FILE
export ENABLE_CHECKPOINT ENABLE_LOGGING MAX_JOBS

unset _out_parent
