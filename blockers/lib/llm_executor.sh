#!/usr/bin/env bash
# llm_executor.sh - LLM execution module
# Responsible for calling different LLM services (Claude, Qwen, Codex) and processing responses

set -euo pipefail

# Load shared configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

# Get compatible timeout prefix (whether --foreground is supported)
get_timeout_prefix() {
    local supports_foreground=0
    if timeout --help 2>&1 | grep -q -- "--foreground"; then
        supports_foreground=1
    fi
    if [[ $supports_foreground -eq 1 ]]; then
        echo "timeout --foreground --signal=TERM --kill-after=10s"
    else
        echo "timeout"
    fi
}

# ========== JSON Extraction Helper Functions ==========

# Function: Extract JSON from markdown code blocks (supports last json block)
extract_json_from_markdown() {
    local content="$1"

    # Create temporary Python script
    local temp_py
    temp_py=$(mktemp /tmp/extract_json_XXXXXX.py)

    cat > "$temp_py" << 'PYTHON_SCRIPT'
import sys
import re
import json

content = sys.stdin.read()

def is_valid_analysis_json(obj):
    """Check if it's a valid analysis result JSON (contains decision field)"""
    if not isinstance(obj, dict):
        return False
    # Check if it contains expected analysis result fields
    return 'decision' in obj or 'blocker_type' in obj or 'reason' in obj

def try_parse_json(json_str):
    """Try to parse JSON string"""
    try:
        return json.loads(json_str.strip())
    except:
        return None

# Strategy 0: Codex CLI special format handling
# Codex output format: "codex\n{json...}" or standalone JSON line at end of file
lines = content.split('\n')

# 0.1: Find JSON after "codex" tag (supports multiline)
for i, line in enumerate(lines):
    if line.strip() == 'codex' and i + 1 < len(lines):
        # Collect lines after codex tag until next tag or end of file
        json_lines = []
        brace_count = 0
        started = False
        for j in range(i + 1, len(lines)):
            l = lines[j]
            stripped = l.strip()

            # Encounter new tag, stop collecting
            if stripped in ('thinking', 'exec', 'codex', 'user', 'assistant', 'tokens used'):
                break

            # Skip pure number lines (token stats)
            if stripped.isdigit():
                break

            if '{' in l:
                started = True

            if started:
                json_lines.append(l)
                brace_count += l.count('{') - l.count('}')

                # JSON is complete
                if brace_count == 0 and json_lines:
                    json_str = '\n'.join(json_lines)
                    parsed = try_parse_json(json_str)
                    if parsed and is_valid_analysis_json(parsed):
                        # Return compact format
                        print(json.dumps(parsed))
                        sys.exit(0)
                    break

# 0.2: Search for standalone single-line JSON from end of file (skip thinking block content)
# First mark ranges of all thinking blocks
thinking_ranges = []
in_thinking_block = False
thinking_start = -1

for i, line in enumerate(lines):
    stripped = line.strip()
    if stripped == 'thinking':
        in_thinking_block = True
        thinking_start = i
    elif in_thinking_block and stripped in ('exec', 'codex', 'user', 'assistant'):
        thinking_ranges.append((thinking_start, i))
        in_thinking_block = False

# If file ends while still in thinking block
if in_thinking_block:
    thinking_ranges.append((thinking_start, len(lines)))

def is_in_thinking(line_idx):
    for start, end in thinking_ranges:
        if start <= line_idx < end:
            return True
    return False

# Search for single-line JSON from end
for i in range(len(lines) - 1, -1, -1):
    # Skip lines inside thinking block
    if is_in_thinking(i):
        continue

    line = lines[i].strip()

    # Skip empty lines and metadata lines
    if not line or line.startswith('tokens used') or line.isdigit():
        continue

    # Skip tag lines
    if line in ('thinking', 'exec', 'codex', 'user', 'assistant'):
        continue

    # Try to parse as single-line JSON
    if line.startswith('{') and line.endswith('}'):
        parsed = try_parse_json(line)
        if parsed and is_valid_analysis_json(parsed):
            print(line)
            sys.exit(0)

# Strategy 1: Find all ```json ... ``` code blocks (including newlines)
# But skip code blocks inside thinking blocks
matches = list(re.finditer(r'```json\s*(.*?)\s*```', content, re.DOTALL))

if matches:
    # Traverse from back to front, prefer last code block
    for match in reversed(matches):
        # Check if this match is inside thinking block
        match_start = match.start()
        # Calculate line number corresponding to match position
        match_line = content[:match_start].count('\n')

        if is_in_thinking(match_line):
            continue  # Skip code blocks inside thinking blocks

        json_str = match.group(1).strip()
        parsed = try_parse_json(json_str)
        if parsed and is_valid_analysis_json(parsed):
            print(json.dumps(parsed))
            sys.exit(0)

# Strategy 2: Try to find any block surrounded by ``` (not limited to ```json), but skip thinking blocks
code_block_matches = list(re.finditer(r'```\s*(.*?)\s*```', content, re.DOTALL))
for match in reversed(code_block_matches):
    # Check if inside thinking block
    match_start = match.start()
    match_line = content[:match_start].count('\n')

    if is_in_thinking(match_line):
        continue

    json_str = match.group(1).strip()
    if json_str.startswith(('c\n', 'cpp\n', 'python\n', 'bash\n', 'json\n')):
        json_str = json_str.split('\n', 1)[1] if '\n' in json_str else json_str
    parsed = try_parse_json(json_str)
    if parsed and is_valid_analysis_json(parsed):
        print(json.dumps(parsed))
        sys.exit(0)

# Strategy 3: Find last complete JSON object (brace matching, improved version)
# Start from end, try multiple possible end positions
search_pos = len(content) - 1
attempts = 0
max_attempts = 10  # Try up to 10 different JSON blocks

while search_pos > 0 and attempts < max_attempts:
    idx_end = content.rfind('}', 0, search_pos + 1)
    if idx_end < 0:
        break

    brace_count = 1
    idx_start = idx_end - 1
    while idx_start >= 0 and brace_count > 0:
        if content[idx_start] == '}':
            brace_count += 1
        elif content[idx_start] == '{':
            brace_count -= 1
        idx_start -= 1

    if brace_count == 0:
        json_str = content[idx_start + 1:idx_end + 1]
        parsed = try_parse_json(json_str)
        if parsed and is_valid_analysis_json(parsed):
            print(json_str)
            sys.exit(0)

    # Continue searching forward
    search_pos = idx_end - 1
    attempts += 1

sys.exit(1)
PYTHON_SCRIPT

    # Run Python script
    local json_block
    json_block=$(echo "$content" | python3 "$temp_py" 2>/dev/null)
    local py_exit=$?

    # Clean up temporary files
    rm -f "$temp_py"

    # Validate extraction result
    if [[ $py_exit -eq 0 ]] && [[ -n "$json_block" ]] && echo "$json_block" | jq -e . >/dev/null 2>&1; then
        echo "$json_block"
        return 0
    fi

    return 1
}

# Function: Extract and clean JSON response
extract_json_response() {
    local raw_file="$1"
    local output_file="$2"
    local fn="$3"
    local src="$4"

    log_stdout "INFO" "Extracting JSON from $raw_file -> $output_file"

    # Check if it's a timeout error JSON file
    if [[ -f "${raw_file}.json" ]]; then
        log_stdout "INFO" "Found timeout process error JSON file"
        cp "${raw_file}.json" "$output_file"
        return
    fi

    # Read raw file content
    local raw_content=$(<"$raw_file")

    # Strategy 1: Check if raw output is valid JSON
    if echo "$raw_content" | jq -e . >/dev/null 2>&1; then
        log_stdout "INFO" "Raw output is valid JSON"

        # Check if it's Claude CLI JSON output format (contains type field)
        if echo "$raw_content" | jq -e '.type' >/dev/null 2>&1; then
            log_stdout "INFO" "Detected Claude CLI JSON format"
            local json_type=$(echo "$raw_content" | jq -r '.type')

            if [[ "$json_type" == "result" ]]; then
                log_stdout "INFO" "Extracting result field from Claude CLI response"
                local result_field=$(echo "$raw_content" | jq -r '.result // empty')

                if [[ -n "$result_field" ]]; then
                    if echo "$result_field" | jq -e . >/dev/null 2>&1; then
                        log_stdout "INFO" "Result field is valid JSON"
                        echo "$result_field" | jq . > "$output_file"
                        return
                    else
                        log_stdout "INFO" "Result field is string, attempting to extract JSON..."
                        if extracted_json=$(extract_json_from_markdown "$result_field"); then
                            log_stdout "INFO" "Successfully extracted JSON from result string"
                            echo "$extracted_json" | jq . > "$output_file"
                            return
                        fi
                    fi
                fi
            fi
        fi

    # Try to extract response field (fallback format)
        if echo "$raw_content" | jq -e '.response' >/dev/null 2>&1; then
            local response_content=$(echo "$raw_content" | jq -r '.response')
            log_stdout "INFO" "Found response field"

            if echo "$response_content" | jq -e . >/dev/null 2>&1; then
                log_stdout "INFO" "Response is valid JSON, using it"
                echo "$response_content" | jq . > "$output_file"
                return
            fi

            log_stdout "INFO" "Response contains markdown, trying to extract JSON..."
            if extracted_json=$(extract_json_from_markdown "$response_content"); then
                log_stdout "INFO" "Successfully extracted JSON from markdown"
                echo "$extracted_json" | jq . > "$output_file"
                return
            fi
        else
            log_stdout "INFO" "No response field, using raw JSON directly"
            echo "$raw_content" | jq . > "$output_file"
            return
        fi
    fi

    # Strategy 2: Raw output is not valid JSON, try to extract from Markdown
    log_stdout "INFO" "Raw output is not valid JSON, trying to extract from markdown..."
    if extracted_json=$(extract_json_from_markdown "$raw_content"); then
        log_stdout "INFO" "Successfully extracted JSON from markdown"
        echo "$extracted_json" | jq . > "$output_file"
        return
    fi

    # Strategy 3: Try to remove common markdown markers
    log_stdout "INFO" "Trying to clean markdown formatting..."
    local cleaned_content=$(echo "$raw_content" | sed 's/```json//g' | sed 's/```//g' | sed '/^$/d' | tr '\n' ' ')
    if echo "$cleaned_content" | jq -e . >/dev/null 2>&1; then
        log_stdout "INFO" "Successfully cleaned markdown formatting"
        echo "$cleaned_content" | jq . > "$output_file"
        return
    fi

    # If all fail, create error response
    log_stdout "ERROR" "Could not extract valid JSON, creating error response"
    local preview_text=$(echo "$raw_content" | head -c 300 | sed 's/"/\\"/g')
    jq -n --arg fn "$fn" --arg src "$src" --arg out "$preview_text" '{
        decision: "uncertain",
        blocker_type: "json_extraction_failed",
        reason: ("Failed to extract valid JSON from LLM output for function " + $fn + ". Output does not contain a valid JSON object or response field."),
        recommendations: [
            "Review the LLM CLI configuration and output format",
            ("Raw output preview: " + $out)
        ]
    }' > "$output_file"
}

# ========== LLM Service Call Functions ==========

# Claude CLI call function
run_claude_with_cleanup() {
    local prompt_file="$1"
    local raw_output_file="$2"
    local fn="$3"
    local include_dirs="${4:-}"

    log_stdout "INFO" "Starting Claude CLI for function: $fn"

    # Build --add-dir arguments
    local add_dir_args=""
    if [[ -n "$CLAUDE_ADD_DIR" ]]; then
        add_dir_args="--add-dir '$CLAUDE_ADD_DIR'"
    fi

    if [[ -n "$include_dirs" ]]; then
        IFS=':' read -ra dir_array <<< "$include_dirs"
        for dir in "${dir_array[@]}"; do
            if [[ -n "$dir" ]]; then
                add_dir_args="$add_dir_args --add-dir '$dir'"
            fi
        done
    fi

    # Execute command with timeout (foreground mode, ensure SIGINT is received), pass prompt via redirect
    local TO_PREFIX;
    TO_PREFIX=$(get_timeout_prefix)
    if $TO_PREFIX 200 \
         bash -c "'$CLAUDE_CMD' -p - --output-format json --model '$CLAUDE_MODEL' $add_dir_args" \
         < "$prompt_file" > "$raw_output_file" 2>&1; then
        log_stdout "INFO" "Claude CLI completed successfully for function: $fn"
        return 0
    else
        local exit_code=$?
        log_stdout "ERROR" "Claude CLI failed or timed out, function: $fn (exit code: $exit_code)"
        echo "CLAUDE_CLI_ERROR: execution failed or timed out (exit code: $exit_code)" > "$raw_output_file"
        jq -n --arg fn "$fn" '{
            "decision": "uncertain",
            "blocker_type": "execution_timeout",
            "reason": ("Claude CLI execution timed out or failed, function: " + $fn),
            "recommendations": [
                "Increase timeout for complex functions",
                "Check Claude CLI installation and configuration"
            ]
        }' > "${raw_output_file}.json"
        return 1
    fi
}

# Qwen CLI call function
run_qwen_with_cleanup() {
    local prompt_file="$1"
    local raw_output_file="$2"
    local fn="$3"
    local include_dirs="${4:-}"

    log_stdout "INFO" "Starting qwen CLI for function: $fn"

    # Build include-directories arguments
    local include_args=""
    if [[ -n "$include_dirs" ]]; then
        if [[ -n "$SRC_ROOT" ]]; then
            include_args="--include-directories '$SRC_ROOT:$include_dirs'"
        else
            include_args="--include-directories '$include_dirs'"
        fi
    else
        include_args="--include-directories '$SRC_ROOT'"
    fi

    # Execute command with timeout (foreground mode, ensure SIGINT is received), pass prompt via redirect
    local TO_PREFIX;
    TO_PREFIX=$(get_timeout_prefix)
    if $TO_PREFIX 200 \
         bash -c "'$QWEN_CMD' -a $include_args -m '$QWEN_MODEL' -o json" \
         < "$prompt_file" > "$raw_output_file" 2>&1; then
        log_stdout "INFO" "qwen CLI completed successfully for function: $fn"
        return 0
    else
        local exit_code=$?
        log_stdout "ERROR" "qwen CLI failed or timed out, function: $fn (exit code: $exit_code)"
        echo "QWEN_CLI_ERROR: execution failed or timed out (exit code: $exit_code)" > "$raw_output_file"
        jq -n --arg fn "$fn" '{
            "decision": "uncertain",
            "blocker_type": "execution_timeout",
            "reason": ("qwen CLI execution timed out or failed, function: " + $fn),
            "recommendations": [
                "Increase timeout for complex functions",
                "Check qwen CLI installation and configuration"
            ]
        }' > "${raw_output_file}.json"
        return 1
    fi
}

# Codex CLI call function
run_codex_with_cleanup() {
    local prompt_file="$1"
    local raw_output_file="$2"
    local fn="$3"
    local include_dirs="${4:-}"

    log_stdout "INFO" "Starting Codex CLI for function: $fn"

    # Execute command with timeout (foreground mode, ensure SIGINT is received), pass prompt via redirect
    local TO_PREFIX;
    TO_PREFIX=$(get_timeout_prefix)
    if $TO_PREFIX 600 \
         bash -c "'$CODEX_CMD' exec" \
         < "$prompt_file" > "$raw_output_file" 2>&1; then
        log_stdout "INFO" "Codex CLI completed successfully for function: $fn"
        return 0
    else
        local exit_code=$?
        log_stdout "ERROR" "Codex CLI failed or timed out, function: $fn (exit code: $exit_code)"
        echo "CODEX_CLI_ERROR: execution failed or timed out (exit code: $exit_code)" > "$raw_output_file"
        jq -n --arg fn "$fn" '{
            "decision": "uncertain",
            "blocker_type": "execution_timeout",
            "reason": ("Codex CLI execution timed out or failed, function: " + $fn),
            "recommendations": [
                "Increase timeout for complex functions",
                "Check Codex CLI installation and configuration"
            ]
        }' > "${raw_output_file}.json"
        return 1
    fi
}

# Unified LLM call interface
run_llm_with_cleanup() {
    local prompt_file="$1"
    local raw_output_file="$2"
    local fn="$3"
    local include_dirs="${4:-}"

    log_stdout "INFO" "Starting LLM CLI for function: $fn (using $LLM_SERVICE)"

    if [[ "$LLM_SERVICE" == "claude" ]]; then
        run_claude_with_cleanup "$prompt_file" "$raw_output_file" "$fn" "$include_dirs"
    elif [[ "$LLM_SERVICE" == "qwen" ]]; then
        run_qwen_with_cleanup "$prompt_file" "$raw_output_file" "$fn" "$include_dirs"
    elif [[ "$LLM_SERVICE" == "codex" ]]; then
        run_codex_with_cleanup "$prompt_file" "$raw_output_file" "$fn" "$include_dirs"
    else
        log_stdout "ERROR" "Unsupported LLM_SERVICE: $LLM_SERVICE"
        return 1
    fi
}

# Export functions for use by other scripts
if [[ "${BASH_SOURCE[0]}" != "${0}" ]]; then
    export -f extract_json_from_markdown extract_json_response
    export -f run_claude_with_cleanup run_qwen_with_cleanup run_codex_with_cleanup
    export -f run_llm_with_cleanup
fi
