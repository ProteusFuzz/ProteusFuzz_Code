#!/usr/bin/env bash
set -euo pipefail

# Get script directory to locate lib directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/lib"

# Enable logging capability for the wrapper to record failure details
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/logging.sh"

WORK_DIR=""
WORKER_PID=""

register_task_pid() {
    local action="$1"
    [[ -z "${ACTIVE_TASKS_FILE:-}" ]] && return

    local lock_file="${ACTIVE_TASKS_FILE}.lock"
    case "$action" in
        add)
            (
                flock -x 200
                echo "$$" >> "$ACTIVE_TASKS_FILE"
            ) 200>"$lock_file"
            ;;
        remove)
            (
                flock -x 200
                if [[ -f "$ACTIVE_TASKS_FILE" ]]; then
                    grep -v "^$$\$" "$ACTIVE_TASKS_FILE" > "${ACTIVE_TASKS_FILE}.tmp.$$" 2>/dev/null || true
                    mv -f "${ACTIVE_TASKS_FILE}.tmp.$$" "$ACTIVE_TASKS_FILE" 2>/dev/null || true
                fi
            ) 200>"$lock_file"
            ;;
    esac
}

cleanup() {
    local code=$?
    trap - EXIT INT TERM

    if [[ -n "$WORKER_PID" ]] && kill -0 "$WORKER_PID" 2>/dev/null; then
        kill -TERM "$WORKER_PID" 2>/dev/null || true
        wait "$WORKER_PID" 2>/dev/null || true
    fi

    # Only skip cleanup if directory path is empty, keep debug data
    # (work_dir contains prompt/raw results, can be manually cleaned when normal completion)

    register_task_pid remove
    exit "$code"
}

trap cleanup EXIT INT TERM

# Parse command line arguments
TASK_LINE=""
TASK_ID=""
TASK_NUM=""
TOTAL_TASKS=""

# Simple argument parsing
while [[ $# -gt 0 ]]; do
    case "$1" in
        --task-line)
            TASK_LINE="$2"
            shift 2
            ;;
        --task-id)
            TASK_ID="$2"
            shift 2
            ;;
        --task-num)
            TASK_NUM="$2"
            shift 2
            ;;
        --total)
            TOTAL_TASKS="$2"
            shift 2
            ;;
        *)
            # Legacy positional argument support for backward compatibility
            if [[ -z "$TASK_LINE" ]]; then
                TASK_LINE="$1"
            elif [[ -z "$TASK_NUM" ]]; then
                TASK_NUM="$1"
            elif [[ -z "$TOTAL_TASKS" ]]; then
                TOTAL_TASKS="$1"
            else
                echo "ERROR: Too many arguments" >&2
                exit 1
            fi
            shift
            ;;
    esac
done

# Resolve task line if not supplied directly
if [[ -z "$TASK_LINE" ]]; then
    if [[ -z "$TASK_ID" ]]; then
        echo "ERROR: Missing task line (no --task-line or --task-id provided)" >&2
        echo "Usage: $0 --task-line 'TASK_LINE' --task-num NUM --total TOTAL" >&2
        echo "   or: $0 --task-id LINE_NUM --task-num NUM --total TOTAL" >&2
        echo "   or: $0 TASK_LINE TASK_NUM TOTAL (legacy format)" >&2
        exit 1
    fi

    if [[ -z "${TASK_LIST_FILE:-}" ]]; then
        echo "ERROR: TASK_LIST_FILE is not set; cannot resolve task line for ID $TASK_ID" >&2
        exit 1
    fi

    if ! [[ "$TASK_ID" =~ ^[0-9]+$ ]]; then
        echo "ERROR: Invalid task id: $TASK_ID" >&2
        exit 1
    fi

    if [[ ! -r "$TASK_LIST_FILE" ]]; then
        echo "ERROR: Cannot read TASK_LIST_FILE at $TASK_LIST_FILE" >&2
        exit 1
    fi

    TASK_LINE=$(sed -n "${TASK_ID}p" "$TASK_LIST_FILE")
    if [[ -z "$TASK_LINE" ]]; then
        echo "ERROR: Failed to load task line for id $TASK_ID from $TASK_LIST_FILE" >&2
        exit 1
    fi
fi

# Set defaults for optional arguments
TASK_NUM="${TASK_NUM:-0}"
TOTAL_TASKS="${TOTAL_TASKS:-0}"

# Parse the task line to extract components
# Task format: entry_b64|chain_b64|chain_index|counter|safe_fn|output_file
IFS='|' read -r entry_b64 chain_b64 chain_index counter safe_fn output_file <<< "$TASK_LINE"

# Validate task line components
if [[ -z "$entry_b64" ]] || [[ -z "$chain_b64" ]] || [[ -z "$chain_index" ]] || \
   [[ -z "$counter" ]] || [[ -z "$safe_fn" ]] || [[ -z "$output_file" ]]; then
    echo "ERROR: Invalid task line format: $TASK_LINE" >&2
    exit 1
fi

register_task_pid add

# Try to extract function name for more friendly failure logging
FUNCTION_NAME="$safe_fn"
if command -v jq >/dev/null 2>&1; then
    if decoded_entry=$(printf '%s' "$entry_b64" | base64 -d 2>/dev/null); then
        entry_payload="$decoded_entry"
    else
        entry_payload="$entry_b64"
    fi

    fn_candidate=$(printf '%s' "$entry_payload" | jq -r '(.function // .name // .func // "UNKNOWN_FUNCTION")' 2>/dev/null || true)
    if [[ -n "$fn_candidate" ]] && [[ "$fn_candidate" != "null" ]]; then
        FUNCTION_NAME="$fn_candidate"
    fi
fi

# Helper function for writing failures to execution.log
log_chain_failure() {
    local attempts_run="$1"
    local last_exit="$2"
    local last_log="$3"
    local msg="[Task Failure] fn=\"${FUNCTION_NAME}\" safe_fn=${safe_fn} task=${counter} chain=${chain_index} attempts=${attempts_run}/${MAX_ATTEMPTS} last_exit=${last_exit:-unknown}"

    if [[ -n "$WORK_DIR" ]]; then
        msg+=" work_dir=${WORK_DIR}"
        msg+=" prompt=${WORK_DIR}/prompt.txt"
        msg+=" raw=${WORK_DIR}/raw.json"
        msg+=" result=${WORK_DIR}/result.json"
    fi

    msg+=" output_file=${output_file}"
    [[ -n "$last_log" ]] && msg+=" last_attempt_log=${last_log}"

    log_message "ERROR" "$msg"

    if [[ -n "$last_log" ]] && [[ -f "$last_log" ]]; then
        log_message "ERROR" "[Task Failure Detail] --- Begin tail of ${last_log} ---"
        tail -n 40 "$last_log" 2>/dev/null | while IFS= read -r line; do
            log_message "ERROR" "[Task Failure Detail] $line"
        done
        log_message "ERROR" "[Task Failure Detail] --- End tail of ${last_log} ---"
    fi
}

# Create unique working directory
WORK_DIR=$(mktemp -d "${output_file%/*}/work_${counter}_${safe_fn}_chain${chain_index}.XXXXXX")
payload_dir="$WORK_DIR/payload"
mkdir -p "$payload_dir"

ENTRY_PAYLOAD_FILE="$payload_dir/entry.b64"
CHAIN_PAYLOAD_FILE="$payload_dir/chain.b64"
printf '%s' "$entry_b64" > "$ENTRY_PAYLOAD_FILE"
printf '%s' "$chain_b64" > "$CHAIN_PAYLOAD_FILE"

# Prepare task worker arguments
worker_args=(
    --entry-file "$ENTRY_PAYLOAD_FILE"
    --chain-file "$CHAIN_PAYLOAD_FILE"
    --chain-index "$chain_index"
    --mapping-file "${MAPPING_FILE:-}"
    --work-dir "$WORK_DIR"
    --output-file "$output_file"
)

# Add optional arguments if environment variables are set
if [[ "${RESUME_MODE:-0}" == "1" ]]; then
    worker_args+=(--skip-processed)
fi

# Execute task worker with retry logic (max 2 retries = 3 total attempts)
echo "[${TASK_NUM}/${TOTAL_TASKS}] Processing task #${counter} chain #${chain_index}..."

MAX_RETRIES=2
MAX_ATTEMPTS=$((MAX_RETRIES + 1))
ATTEMPT=1
TASK_SUCCESS=0
LAST_EXIT_CODE=""
LAST_ATTEMPT_LOG=""

while [[ $ATTEMPT -le $((MAX_RETRIES + 1)) ]]; do
    if [[ $ATTEMPT -gt 1 ]]; then
        echo "[${TASK_NUM}/${TOTAL_TASKS}] ⚠️  Retry attempt $((ATTEMPT - 1)) for task #${counter} chain #${chain_index}..."
    fi

    attempt_log="${WORK_DIR}/worker_attempt_${ATTEMPT}.log"

    {
        "${LIB_DIR}/task_worker.sh" "${worker_args[@]}"
    } > >(tee "$attempt_log") 2> >(tee -a "$attempt_log" >&2) &
    WORKER_PID=$!

    if wait "$WORKER_PID"; then
        echo "[${TASK_NUM}/${TOTAL_TASKS}] ✅ Completed task #${counter} chain #${chain_index}"
        TASK_SUCCESS=1
        break
    else
        worker_exit=$?
        LAST_EXIT_CODE="$worker_exit"
        LAST_ATTEMPT_LOG="$attempt_log"
        if [[ $ATTEMPT -lt $((MAX_RETRIES + 1)) ]]; then
            echo "[${TASK_NUM}/${TOTAL_TASKS}] ⚠️  Attempt $ATTEMPT failed with exit code $worker_exit, will retry..."
            # Retry after delay to avoid instant duplicates
            sleep 1
        fi
    fi

    WORKER_PID=""
    ATTEMPT=$((ATTEMPT + 1))
done

if [[ $TASK_SUCCESS -eq 1 ]]; then
    exit 0
else
    attempts_run=$((ATTEMPT - 1))
    log_chain_failure "$attempts_run" "$LAST_EXIT_CODE" "$LAST_ATTEMPT_LOG"
    echo "[${TASK_NUM}/${TOTAL_TASKS}] ❌ Failed task #${counter} chain #${chain_index} after $((MAX_RETRIES + 1)) attempts"
    exit 1
fi
