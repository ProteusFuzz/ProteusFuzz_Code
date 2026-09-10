#!/bin/bash
set -euo pipefail

# ==========================================================
# Short fuzzing and coverage evaluation launcher
# ==========================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_SCRIPT="$SCRIPT_DIR/auto_fuzzing_eval.py"

# Default parameters
CONFIG_FILE="config.toml"
MAX_PROCESSES=1
TIMEOUT_SECONDS=300
ENABLE_RESUME=true
CHECKPOINT_FILE=""

# Show help
show_help() {
    cat << EOF
Usage: $0 [options]

Short fuzzing and coverage evaluation automation script

Options:
    -c, --config FILE        Config file path (default: config.toml)
    -p, --processes NUM      Max parallel threads (one entry per thread) (default: 1)
    -t, --timeout SEC        Per-fuzzing timeout in seconds (default: 300)
    -r, --resume             Enable resume (default: enabled)
    --no-resume              Disable resume and restart all tasks
    --checkpoint FILE        Checkpoint file path (default: <output_dir>/.checkpoints/state.json)
    -h, --help              Show this help message

Examples:
    $0                                    # Use defaults (resume enabled)
    $0 -p 2 -t 600                       # 2 parallel processes, 600s timeout
    $0 --config /path/to/config.toml     # Specify config file
    $0 --no-resume                       # Disable resume, restart from scratch
    $0 --checkpoint /tmp/checkpoint.json # Specify checkpoint file

What it does:
    1. Read error_list under new_driver_base_dir in config.toml
    2. Find entries marked "Target line not covered"
    3. Check whether entry is already in coverage_list; skip if so
    4. Compile source with AFL++ into aflpp_synthesized_driver
    5. Run AFL++ fuzzing for the configured duration
    6. Use cov_synthesized_driver to collect coverage and generate an info report
    7. Clean up AFL++ intermediate artifacts
    8. Check whether the target line is covered
    9. Update error_list and coverage_list
    10. Supports resume; can continue after interruption

Resume:
    - Enabled by default; state is saved in ${SCRIPT_DIR}/.checkpoints/state.json
    - Use --no-resume to disable resume, clear prior state, and restart
    - Use Ctrl+C to interrupt; the script saves progress automatically
    - Re-running will continue from the checkpoint

EOF
}

# Parse command line args
while [[ $# -gt 0 ]]; do
    case $1 in
        -c|--config)
            CONFIG_FILE="$2"
            shift 2
            ;;
        -p|--processes)
            MAX_PROCESSES="$2"
            shift 2
            ;;
        -t|--timeout)
            TIMEOUT_SECONDS="$2"
            shift 2
            ;;
        -r|--resume)
            ENABLE_RESUME=true
            shift
            ;;
        --no-resume)
            ENABLE_RESUME=false
            shift
            ;;
        --checkpoint)
            CHECKPOINT_FILE="$2"
            shift 2
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        *)
            echo "❌ Unknown option: $1"
            echo "Use -h or --help to see help"
            exit 1
            ;;
    esac
done

# Validate args
if ! [[ "$MAX_PROCESSES" =~ ^[0-9]+$ ]] || [ "$MAX_PROCESSES" -lt 1 ]; then
    echo "❌ Process count must be a positive integer: $MAX_PROCESSES"
    exit 1
fi

if ! [[ "$TIMEOUT_SECONDS" =~ ^[0-9]+$ ]] || [ "$TIMEOUT_SECONDS" -lt 1 ]; then
    echo "❌ Timeout must be a positive integer: $TIMEOUT_SECONDS"
    exit 1
fi

# Set checkpoint file path
# Defaults to <output_dir>/.checkpoints/state.json; output_dir is read from the config file.
if [ -z "$CHECKPOINT_FILE" ]; then
    # Try to read output_dir from config.
    if command -v python3 >/dev/null 2>&1; then
        OUTPUT_DIR=$(python3 -c "
import tomllib
try:
    with open('$CONFIG_FILE', 'rb') as f:
        config = tomllib.load(f)
    print(config.get('general', {}).get('output_dir', './output'))
except:
    print('./output')
" 2>/dev/null || echo "./output")
    else
        OUTPUT_DIR="./output"
    fi
    CHECKPOINT_FILE="$OUTPUT_DIR/.checkpoints/state.json"
fi

# If resume is disabled, remove the old checkpoint file.
if [ "$ENABLE_RESUME" = false ]; then
    if [ -f "$CHECKPOINT_FILE" ]; then
        echo "⚠ Resume disabled, removing old checkpoint file: $CHECKPOINT_FILE"
        rm -f "$CHECKPOINT_FILE"
    fi
fi

# Set env var for signal handling.
export AUTO_FUZZ_CHECKPOINT="$CHECKPOINT_FILE"

# Signal handler: capture INT/TERM and call flush-inflight.
cleanup_on_signal() {
    echo ""
    echo "⚠ Caught interrupt signal, cleaning running tasks..."
    python3 "$PYTHON_SCRIPT" --config "$CONFIG_FILE" --checkpoint "$AUTO_FUZZ_CHECKPOINT" --flush-inflight 2>/dev/null || true
    echo "✅ Cleanup complete"
    exit 130
}

# Register signal handlers.
trap cleanup_on_signal INT TERM

# Check required files.
if [ ! -f "$PYTHON_SCRIPT" ]; then
    echo "❌ Python script not found: $PYTHON_SCRIPT"
    exit 1
fi

if [ ! -f "$CONFIG_FILE" ]; then
    echo "❌ Config file not found: $CONFIG_FILE"
    exit 1
fi

# Check Python environment.
if ! command -v python3 >/dev/null 2>&1; then
    echo "❌ python3 command not found"
    exit 1
fi

# Check required Python libraries.
python3 -c "import tomllib" 2>/dev/null || python3 -c "import toml" 2>/dev/null || {
    echo "❌ Missing required Python package: toml"
    echo "Install with: pip install toml"
    exit 1
}

# Check fuzzing tools (AFL++ is required).
AFL_AVAILABLE=false

if ! command -v afl-fuzz >/dev/null 2>&1; then
    echo "❌ afl-fuzz command not found (AFL++)"
    echo "  Install AFL++: https://github.com/AFLplusplus/AFLplusplus"
    echo "  This script requires AFL++ for short fuzzing"
    exit 1
else
    AFL_AVAILABLE=true
    echo "✅ AFL++ found and will be used for short fuzzing"
fi

# Check AFL++ compiler.
if ! command -v afl-clang-fast >/dev/null 2>&1; then
    echo "⚠ Warning: afl-clang-fast not found, the script will try $AFLPP_PATH/afl-clang-fast"
else
    echo "✅ afl-clang-fast compiler found"
fi

echo "✅ AFL++ fuzzing and coverage analysis workflow"
echo ""

# Show run info
echo "🚀 Starting short fuzzing and coverage evaluation workflow"
echo "========================================"
echo "Config file: $CONFIG_FILE"
echo "Max parallel processes: $MAX_PROCESSES"
echo "Fuzzing timeout: ${TIMEOUT_SECONDS}s"
echo "Resume: $([ "$ENABLE_RESUME" = true ] && echo "enabled" || echo "disabled")"
echo "Checkpoint file: $CHECKPOINT_FILE"
echo "Working directory: $(pwd)"
echo "Python script: $PYTHON_SCRIPT"
echo ""

# Build Python command args (use array to avoid extra quoting).
PYTHON_ARGS=(--config "$CONFIG_FILE" --max-processes "$MAX_PROCESSES" --timeout "$TIMEOUT_SECONDS" --checkpoint "$CHECKPOINT_FILE")

# If resume is disabled, add --no-resume.
if [ "$ENABLE_RESUME" = false ]; then
    PYTHON_ARGS+=(--no-resume)
fi

# Run the main script.
echo "▶ Running command: python3 \"$PYTHON_SCRIPT\" ${PYTHON_ARGS[*]}"
echo ""

python3 "$PYTHON_SCRIPT" "${PYTHON_ARGS[@]}"

exit_code=$?

if [ $exit_code -eq 0 ]; then
    echo ""
    echo "✅ Short fuzzing and coverage evaluation complete!"
else
    echo ""
    echo "❌ Short fuzzing and coverage evaluation failed (exit code: $exit_code)"
    exit $exit_code
fi
