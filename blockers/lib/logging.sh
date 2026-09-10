#!/usr/bin/env bash
# logging.sh - Logging and checkpoint management module
# Provides thread-safe logging and resume-from-interruption functionality

set -euo pipefail

# Load shared configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

# ========== Initialization Functions ==========

# Initialize logging system
init_logging() {
    if [[ $ENABLE_LOGGING -eq 1 ]]; then
        safe_mkdir "$LOG_DIR" || return 1
        safe_mkdir "$CHECKPOINT_DIR" || return 1

        # Create execution log but don't truncate stats log (accumulate mode)
        > "$EXECUTION_LOG"

        log_message "INFO" "Logging system initialized: $LOG_DIR"
        log_message "INFO" "Token statistics will be appended to: $STATS_LOG"
    fi
}

# ========== Logging Functions (Thread-Safe) ==========

# Thread-safe logging function
log_message() {
    local level="$1"
    local message="$2"

    if [[ $ENABLE_LOGGING -eq 1 ]]; then
        local timestamp=$(get_timestamp)
        # Use atomic write to avoid concurrent conflicts
        echo "[${timestamp}] [${level}] ${message}" | flock -x "$EXECUTION_LOG.lock" tee -a "$EXECUTION_LOG" >/dev/null
    fi
}

# Token consumption logging function (extracts token info from JSON format output)
log_token_consumption() {
    local fn="$1"
    local chain_index="$2"
    local raw_file="$3"

    if [[ ! -f "$raw_file" ]] || [[ $ENABLE_LOGGING -eq 0 ]]; then
        return 1
    fi

    local file_name=$(basename "$raw_file" "_raw.json")
    local token_info=""

    # Strategy 1: Extract "tokens used" line from Codex output
    if grep -q "tokens used" "$raw_file" 2>/dev/null; then
        local tokens=$(grep -A 1 "tokens used" "$raw_file" 2>/dev/null | tail -1 | tr -d ' ,')
        if [[ -n "$tokens" ]] && [[ "$tokens" =~ ^[0-9]+$ ]]; then
            token_info="tokens_used: ${tokens}"
        fi
    fi

    # Strategy 2: Extract token info from Claude JSON format output
    if [[ -z "$token_info" ]] && jq -e '.usage' "$raw_file" >/dev/null 2>&1; then
        local input_tokens=$(jq -r '.usage.input_tokens // .modelUsage.[].inputTokens // 0' "$raw_file")
        local output_tokens=$(jq -r '.usage.output_tokens // .modelUsage.[].outputTokens // 0' "$raw_file")
        local cache_read=$(jq -r '.usage.cache_read_input_tokens // .modelUsage.[].cacheReadInputTokens // 0' "$raw_file")
        local cache_creation=$(jq -r '.usage.cache_creation_input_tokens // .modelUsage.[].cacheCreationInputTokens // 0' "$raw_file")
        local cost=$(jq -r '.total_cost_usd // .modelUsage.[].costUSD // 0' "$raw_file")

        token_info="input: ${input_tokens}, output: ${output_tokens}, cache_read: ${cache_read}, cache_creation: ${cache_creation}, cost: \$${cost}"
    fi

    # Strategy 3: Extract token info from Qwen JSON format output
    if [[ -z "$token_info" ]] && jq -e '.modelUsage' "$raw_file" >/dev/null 2>&1; then
        local input_tokens=$(jq -r '.modelUsage | to_entries[0].value.inputTokens // 0' "$raw_file")
        local output_tokens=$(jq -r '.modelUsage | to_entries[0].value.outputTokens // 0' "$raw_file")
        local cost=$(jq -r '.modelUsage | to_entries[0].value.costUSD // 0' "$raw_file")

        token_info="input: ${input_tokens}, output: ${output_tokens}, cost: \$${cost}"
    fi

    # Fallback: Get file size as rough indicator
    if [[ -z "$token_info" ]]; then
        local file_size=$(wc -c < "$raw_file" 2>/dev/null || echo "0")
        token_info="file_size: ${file_size}bytes (token info not found)"
    fi

    # Thread-safe write to stats log
    local log_entry="[$(get_timestamp)] [$file_name] function: $fn, chain: $chain_index, $token_info"
    echo "$log_entry" | flock -x "$STATS_LOG.lock" tee -a "$STATS_LOG" >/dev/null
}

# ========== Checkpoint Management Functions (Thread-Safe) ==========

# Save progress checkpoint (use file lock for atomicity)
save_checkpoint() {
    local fn="$1"
    local chain_index="$2"
    local result_file="$3"
    local status="$4"  # "success", "failed", "skipped"

    if [[ $ENABLE_CHECKPOINT -eq 0 ]]; then
        return 0
    fi

    # Use file lock for concurrent safety
    (
        flock -x 200

        # Initialize or read existing checkpoint
        if [[ -f "$CHECKPOINT_FILE" ]]; then
            local checkpoint=$(<"$CHECKPOINT_FILE")
        else
            local checkpoint='{"processed": [], "failed": [], "skipped": []}'
        fi

        local item="${fn}_chain${chain_index}"

        # Update progress using jq
        case "$status" in
            "success")
                checkpoint=$(echo "$checkpoint" | jq --arg item "$item" '.processed += [$item] | .processed |= unique')
                ;;
            "failed")
                checkpoint=$(echo "$checkpoint" | jq --arg item "$item" '.failed += [$item] | .failed |= unique')
                ;;
            "skipped")
                checkpoint=$(echo "$checkpoint" | jq --arg item "$item" '.skipped += [$item] | .skipped |= unique')
                ;;
        esac

        # Atomic write (write to temp file first, then rename)
        local temp_file="${CHECKPOINT_FILE}.tmp.$$"
        echo "$checkpoint" > "$temp_file"
        mv -f "$temp_file" "$CHECKPOINT_FILE"

    ) 200>"$CHECKPOINT_FILE.lock"
}

# Check if already processed (thread-safe read)
is_already_processed() {
    local fn="$1"
    local chain_index="$2"

    if [[ $ENABLE_CHECKPOINT -eq 0 ]] || [[ ! -f "$CHECKPOINT_FILE" ]]; then
        return 1  # Not enabled or file doesn't exist
    fi

    local item="${fn}_chain${chain_index}"

    # Use shared lock for reading (allows concurrent reads)
    (
        flock -s 200
        if jq -e ".processed[] | select(. == \"$item\")" "$CHECKPOINT_FILE" >/dev/null 2>&1; then
            return 0  # Already processed
        fi
        return 1  # Not processed
    ) 200>"$CHECKPOINT_FILE.lock"
}

# Display progress summary
show_progress_summary() {
    if [[ $ENABLE_CHECKPOINT -eq 1 ]] && [[ -f "$CHECKPOINT_FILE" ]]; then
        echo ""
        echo "========== Execution Progress Summary =========="
        local processed=$(jq '.processed | length' "$CHECKPOINT_FILE" 2>/dev/null || echo "0")
        local failed=$(jq '.failed | length' "$CHECKPOINT_FILE" 2>/dev/null || echo "0")
        local skipped=$(jq '.skipped | length' "$CHECKPOINT_FILE" 2>/dev/null || echo "0")

        echo "✅ Completed: $processed"
        echo "❌ Failed: $failed"
        echo "⏭️  Skipped: $skipped"
        echo "=============================="
    fi

    if [[ $ENABLE_LOGGING -eq 1 ]] && [[ -f "$STATS_LOG" ]]; then
        echo ""
        echo "========== Token Consumption Statistics =========="
        tail -20 "$STATS_LOG" 2>/dev/null || echo "No statistics data"
        echo "=============================="
    fi
}

# Export functions for use by other scripts
if [[ "${BASH_SOURCE[0]}" != "${0}" ]]; then
    # Export when sourced
    export -f init_logging log_message log_token_consumption
    export -f save_checkpoint is_already_processed show_progress_summary
fi
