#!/bin/bash
set -uo pipefail

# ========= Configuration =========
SRC_DIR="$1"
DRIVER_SRC="$2"
DRIVER_BIN="$SRC_DIR/cov_synthesized_driver"
OUTPUT_DIR="$SRC_DIR/coverage_output"
RUN_ID="${RUN_ID:-$(date +%s)_$$}"
SUBDIR_BASE_NAME="seeds"
SUBDIR_NAME="${SUBDIR_BASE_NAME}_${RUN_ID}"

# ========= Timeout per seed (seconds) =========
TIMEOUT_SEC="${TIMEOUT_SEC:-60}"
# ========= Timeout percentage threshold (percent, abandon driver if exceeded) =========
TIMEOUT_PERCENTAGE_THRESHOLD="${TIMEOUT_PERCENTAGE_THRESHOLD:-30}"

if command -v timeout >/dev/null 2>&1; then
  USE_TIMEOUT=1
  echo "⏱️ Per-seed timeout: ${TIMEOUT_SEC}s (using GNU timeout)"
  echo "⚠️ Timeout percentage threshold: ${TIMEOUT_PERCENTAGE_THRESHOLD}% (driver will be abandoned if exceeded)"
else
  USE_TIMEOUT=0
  echo "⚠️ 'timeout' command not found, no timeout will be applied (install coreutils or add busybox timeout)"
fi

# ========= tmpfs configuration and check =========
TMPFS_PROFRAW_DIR="${TMPFS_PROFRAW_DIR:-/dev/shm}"
FORCE_DISK="${FORCE_DISK:-0}"
TMPFS_LOW_THRESHOLD_MB="${TMPFS_LOW_THRESHOLD_MB:-2048}"
USE_TMPFS=0
HAS_USED_TMPFS=0  # Flag indicating if tmpfs was ever used
VALID_SEED_SUBDIRS=()
DISK_SUBDIR=""    # Disk directory for downgrade

# Use temporary file to store valid directory list (instead of invalid array export)
VALID_DIRS_FILE="/tmp/valid_seed_dirs_$$.txt"
# Initialize as empty file
: > "$VALID_DIRS_FILE"

if [ "${FORCE_DISK}" -eq 1 ]; then
    echo "ℹ️ FORCE_DISK=1, forcing use of regular disk"
else
    # Check if tmpfs is available: exists -> mountpoint -> findmnt type -> space -> write permission
    if [ -d "$TMPFS_PROFRAW_DIR" ]; then
        # Check if it's a mountpoint
        if command -v mountpoint >/dev/null 2>&1; then
            if mountpoint -q "$TMPFS_PROFRAW_DIR" 2>/dev/null; then
                # Check filesystem type
                if command -v findmnt >/dev/null 2>&1; then
                    FS_TYPE=$(findmnt -n -o FSTYPE "$TMPFS_PROFRAW_DIR" 2>/dev/null)
                    if [ "$FS_TYPE" = "tmpfs" ]; then
                        # Check available space (at least 8GB)
                        AVAILABLE_MB=$(df -m "$TMPFS_PROFRAW_DIR" 2>/dev/null | awk 'NR==2 {print $4}')
                        if [ -n "$AVAILABLE_MB" ] && [ "$AVAILABLE_MB" -ge 8192 ]; then
                            # Check write permission
                            if [ -w "$TMPFS_PROFRAW_DIR" ]; then
                                USE_TMPFS=1
                                echo "✅ tmpfs enabled: $TMPFS_PROFRAW_DIR (available: ${AVAILABLE_MB}MB)"
                            else
                                echo "⚠️ tmpfs directory not writable, will use regular disk"
                            fi
                        else
                            echo "⚠️ tmpfs available space insufficient (<8GB), will use regular disk"
                        fi
                    else
                        echo "⚠️ $TMPFS_PROFRAW_DIR is not tmpfs filesystem (type: $FS_TYPE), will use regular disk"
                    fi
                else
                    echo "⚠️ findmnt command not found, cannot check filesystem type, will use regular disk"
                fi
            else
                echo "⚠️ $TMPFS_PROFRAW_DIR is not mounted as tmpfs, will use regular disk"
            fi
        else
            echo "⚠️ mountpoint command not found, cannot check mountpoint, will use regular disk"
        fi
    else
        echo "⚠️ tmpfs directory does not exist: $TMPFS_PROFRAW_DIR, will use regular disk"
    fi
fi

# ========= Read configuration from config.toml =========
CONFIG_FILE="config.toml"
if [ ! -f "$CONFIG_FILE" ]; then
    echo "❌ Configuration file not found: $CONFIG_FILE"
    exit 1
fi

echo "📖 Reading configuration file..."

# Prefer seed_test, fall back to seed_path
SEED_PATH=$(python3 - <<'PYCODE'
import tomllib
import os
with open("config.toml", "rb") as f:
    cfg = tomllib.load(f)
next_round = cfg.get("next_round", {})
# Prefer seed_test
seed_test = next_round.get("seed_test", "")
seed_path = next_round.get("seed_path", "")

# Check if seed_test exists and has content
if seed_test and os.path.isdir(seed_test) and os.listdir(seed_test):
    print(seed_test)
else:
    print(seed_path)
PYCODE
)

if [ -z "$SEED_PATH" ]; then
    echo "❌ No valid seed path found in config.toml"
    exit 1
fi

if [ ! -d "$SEED_PATH" ]; then
    echo "❌ Seed directory does not exist: $SEED_PATH"
    exit 1
fi

# Show which seed path type is being used
if [[ "$SEED_PATH" == *"seed_test"* ]]; then
    echo "ℹ️ Using test seed path (seed_test): $SEED_PATH"
else
    echo "ℹ️ Using standard seed path (seed_path): $SEED_PATH"
fi


# ========= Derive build script path from seed_path =========
PROJECT_BASE=$(echo "$SEED_PATH" | sed -E 's|(.*)/[^/]+$|\1|')
BUILD_SCRIPT="$PROJECT_BASE/latest/out/fuzz_driver/build_additional_synthesized_driver.sh"

if [ ! -f "$BUILD_SCRIPT" ]; then
    echo "❌ Build script not found: $BUILD_SCRIPT"
    exit 1
fi

echo "✅ Build script found: $BUILD_SCRIPT"

# ========= Extract cov compile command from build script =========
echo "🔍 Parsing compile command..."

# Extract cov compile command line
COV_COMPILE_LINE=$(grep -A 1 "^# cov$" "$BUILD_SCRIPT" | tail -n 1)

if [ -z "$COV_COMPILE_LINE" ]; then
    echo "❌ Cannot extract cov compile command from build script"
    exit 1
fi

# Extract workspace prefix before database from seed_path (e.g., /root/cov_fuzz)
WORKSPACE_PREFIX=$(echo "$SEED_PATH" | grep -oP '^.*(?=/database)')

if [ -z "$WORKSPACE_PREFIX" ]; then
    echo "⚠️ Warn: Cannot extract workspace prefix from seed_path, using default: /root/cov_fuzz"
    WORKSPACE_PREFIX="/root/cov_fuzz"
fi

echo "ℹ️ Workspace prefix: $WORKSPACE_PREFIX"

# Use Python to parse compile command, replace source file and output paths, convert relative to absolute
read -r CXX COMPILE_PARAMS < <(python3 - "$COV_COMPILE_LINE" "$DRIVER_SRC" "$DRIVER_BIN" "$WORKSPACE_PREFIX" <<'PYCODE'
import sys
import shlex
import os

compile_line = sys.argv[1]
driver_src = sys.argv[2]
driver_bin = sys.argv[3]
workspace_prefix = sys.argv[4]

# Split command line
parts = shlex.split(compile_line)

# Extract compiler (first parameter)
compiler = parts[0]
new_parts = []

def normalize_path(path_str):
    """Convert relative path to absolute path"""
    # If path is already absolute (starts with workspace_prefix), return as-is
    if path_str.startswith(workspace_prefix):
        return path_str

    # If starts with /root/cov_fuzz (same as workspace_prefix), return as-is
    if path_str.startswith('/'):
        # Check if starts with common absolute path prefixes
        if path_str.startswith(('/usr/', '/lib/', '/opt/', '/etc/')):
            return path_str
        # If other absolute path but not system path, may need completion
        if not path_str.startswith(workspace_prefix):
            # Assume project-related path, needs completion
            return path_str
        return path_str

    # Relative path, need to prepend workspace_prefix
    # Handle paths starting with database/
    if path_str.startswith('database/'):
        return os.path.join(workspace_prefix, path_str)

    # Handle other relative paths
    return os.path.join(workspace_prefix, path_str)

i = 1
while i < len(parts):
    part = parts[i]

    # Skip original source file path (containing synthesized/*.c or *.cpp)
    if 'synthesized' in part and (part.endswith('.c') or part.endswith('.cpp') or part.endswith('.cc')):
        new_parts.append(driver_src)
        i += 1
        continue

    # Replace output file path
    if part == '-o' and i + 1 < len(parts):
        new_parts.append('-o')
        new_parts.append(driver_bin)
        i += 2
        continue

    # Handle -I (include) paths
    if part.startswith('-I'):
        if len(part) > 2:  # -I/path/to/include
            include_path = part[2:]
            normalized = normalize_path(include_path)
            new_parts.append(f'-I{normalized}')
        else:  # -I /path/to/include (next param is path)
            new_parts.append(part)
            if i + 1 < len(parts):
                i += 1
                include_path = parts[i]
                normalized = normalize_path(include_path)
                new_parts.append(normalized)
        i += 1
        continue

    # Handle -L (library) paths
    if part.startswith('-L'):
        if len(part) > 2:  # -L/path/to/lib
            lib_path = part[2:]
            normalized = normalize_path(lib_path)
            new_parts.append(f'-L{normalized}')
        else:  # -L /path/to/lib
            new_parts.append(part)
            if i + 1 < len(parts):
                i += 1
                lib_path = parts[i]
                normalized = normalize_path(lib_path)
                new_parts.append(normalized)
        i += 1
        continue

    # Handle library file paths (.a, .so files)
    if part.endswith(('.a', '.so')) or '.so.' in part:
        normalized = normalize_path(part)
        new_parts.append(normalized)
        i += 1
        continue

    # Other params added directly
    new_parts.append(part)
    i += 1

# Output: compiler params_list
params_str = ' '.join(shlex.quote(p) for p in new_parts)
print(f"{compiler} {params_str}")
PYCODE
)

if [ -z "$CXX" ] || [ -z "$COMPILE_PARAMS" ]; then
    echo "❌ Failed to parse compile parameters"
    exit 1
fi

echo "✅ Compiler: $CXX"
echo "✅ Compile parameters extracted and normalized"

# ========= Collect seed files =========
SEED_COUNT=$(find "$SEED_PATH" -maxdepth 1 -type f -size +0c | wc -l)

if [ "$SEED_COUNT" -eq 0 ]; then
    echo "❌ No valid seed files found under $SEED_PATH"
    exit 1
fi

echo "ℹ️ Found $SEED_COUNT seed files"

SEED_DIRS=("$SEED_PATH")

# Dry Run Configuration
DRY_RUN_SEED_COUNT="${DRY_RUN_SEED_COUNT:-10}"
DRY_RUN_ASAN_OPTIONS="${DRY_RUN_ASAN_OPTIONS:-abort_on_error=1:detect_stack_use_after_return=1:alloc_dealloc_mismatch=1:symbolize=1}"
DRY_RUN_SANITIZER_PATTERN="${DRY_RUN_SANITIZER_PATTERN:-AddressSanitizer|UndefinedBehaviorSanitizer|UBSan|heap-buffer-overflow|heap-use-after-free|stack-buffer-overflow|use-after-free|global-buffer-overflow}"
DRY_RUN_UBSAN_PATTERN="${DRY_RUN_UBSAN_PATTERN:-UndefinedBehaviorSanitizer|UBSan}"
DRY_RUN_TIMEOUT_SEC="${DRY_RUN_TIMEOUT_SEC:-120}"
DRY_RUN_TIMEOUT_LIMIT="${DRY_RUN_TIMEOUT_LIMIT:-5}"
DRY_RUN_TIMEOUT_COUNT=0

emit_sanitizer_payload_and_exit() {
    local seed_path="$1"
    local log_path="$2"
    local exit_code="$3"
    local raw_type="$4"
    local sanitizer_type="${raw_type,,}"
    local payload
    payload=$(python3 - <<'PYCODE' "$log_path" "$seed_path" "$exit_code" "$sanitizer_type"
import json
import sys
from pathlib import Path

log_path, seed_path, exit_code, sanitizer_type = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
try:
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
except OSError:
    lines = ["<failed to read ASan log>\n"]

max_tail = 120
if len(lines) > max_tail * 2:
    trimmed = lines[:max_tail] + ["\n...<asan log truncated>...\n"] + lines[-max_tail:]
else:
    trimmed = lines

payload = {
    "type": sanitizer_type,
    "stage": "runtime",
    "prompt_hint": "runtime_sanitizer",
    "seed": seed_path,
    "exit_code": exit_code,
    "log": "".join(trimmed)
}
print(json.dumps(payload, ensure_ascii=False))
PYCODE
)
    echo "__ASAN_RUNTIME_ERROR_BEGIN__"
    echo "$payload"
    echo "__ASAN_RUNTIME_ERROR_END__"
    rm -f "$log_path"
    exit 3
}

run_single_dry_seed() {
    local seed_path="$1"
    local log_file
    log_file=$(mktemp)
    echo "   ↪️ Dry Run seed: $seed_path"
    if [ "$USE_TIMEOUT" -eq 1 ]; then
        LLVM_PROFILE_FILE="/dev/null" ASAN_OPTIONS="$DRY_RUN_ASAN_OPTIONS" \
            timeout --kill-after=2s "${DRY_RUN_TIMEOUT_SEC}s" "$DRIVER_BIN" "$seed_path" >"$log_file" 2>&1
    else
        LLVM_PROFILE_FILE="/dev/null" ASAN_OPTIONS="$DRY_RUN_ASAN_OPTIONS" \
            "$DRIVER_BIN" "$seed_path" >"$log_file" 2>&1
    fi
    local rc=$?
    if [ "$USE_TIMEOUT" -eq 1 ] && { [ $rc -eq 124 ] || [ $rc -eq 137 ]; }; then
        echo "❌ Dry Run timeout: seed $seed_path exceeded ${DRY_RUN_TIMEOUT_SEC}s"
        if [ -s "$log_file" ]; then
            echo "   Dry Run output (last 40 lines):"
            tail -n 40 "$log_file"
        fi
        DRY_RUN_TIMEOUT_COUNT=$((DRY_RUN_TIMEOUT_COUNT + 1))
        echo "   ⚠️ Dry Run timeout count: ${DRY_RUN_TIMEOUT_COUNT}/${DRY_RUN_TIMEOUT_LIMIT}"
        if [ "$DRY_RUN_TIMEOUT_COUNT" -ge "$DRY_RUN_TIMEOUT_LIMIT" ]; then
            echo "❌ Dry Run timeout threshold reached, terminating coverage process"
            rm -f "$log_file"
            exit 4
        fi
        rm -f "$log_file"
        return 0
    fi
    if grep -Eq "$DRY_RUN_SANITIZER_PATTERN" "$log_file"; then
        local sanitizer_type="asan"
        if grep -Eq "$DRY_RUN_UBSAN_PATTERN" "$log_file"; then
            sanitizer_type="ubsan"
            echo "❌ Dry Run triggered UBSan: $seed_path"
        else
            echo "❌ Dry Run triggered ASan: $seed_path"
        fi
        emit_sanitizer_payload_and_exit "$seed_path" "$log_file" "$rc" "$sanitizer_type"
    fi
    if [ $rc -ne 0 ]; then
        echo "⚠️ Dry Run warning: seed $seed_path exited with non-zero (exit code $rc), but no ASan detected"
        if [ -s "$log_file" ]; then
            echo "   Dry Run output (last 40 lines):"
            tail -n 40 "$log_file"
        fi
        rm -f "$log_file"
        return 0
    fi
    rm -f "$log_file"
}

perform_dry_run() {
    local available=${#all_seeds[@]}
    if [ "$available" -eq 0 ]; then
        echo "❌ No seeds found in Dry Run phase"
        exit 1
    fi
    local desired="$DRY_RUN_SEED_COUNT"
    if [ "$desired" -le 0 ]; then
        echo "ℹ️ Dry Run disabled (DRY_RUN_SEED_COUNT=$desired)"
        return
    fi
    if [ "$desired" -gt "$available" ]; then
        desired="$available"
    fi
    local -a selected_seeds=()
    if command -v shuf >/dev/null 2>&1; then
        mapfile -t selected_seeds < <(printf '%s\n' "${all_seeds[@]}" | shuf | head -n "$desired")
    else
        selected_seeds=("${all_seeds[@]:0:desired}")
    fi
    echo -e "\n🚦 Dry Run phase: randomly selecting ${#selected_seeds[@]} / $available seeds for ASan pre-check"
    if [ "$USE_TIMEOUT" -eq 1 ]; then
        echo "   ⏱️ Dry Run single seed max ${DRY_RUN_TIMEOUT_SEC}s (timeout threshold ${DRY_RUN_TIMEOUT_LIMIT} times)"
    else
        echo "   ⚠️ Dry Run timeout not enabled (missing timeout command)"
    fi
    for seed in "${selected_seeds[@]}"; do
        run_single_dry_seed "$seed"
    done
    echo "✅ Dry Run completed, no ASan crashes detected"
}

# ========= Utility functions =========
cleanup_temp_files() {
    local exit_code=$?

    if [ $exit_code -eq 0 ]; then
        echo -e "\n🧹 Cleaning up temporary files..."
    else
        echo -e "\n⚠️ Abnormal exit (exit code: $exit_code), performing cleanup..."
    fi

    # Collect all directories that need cleanup
    local target_dirs=("$OUTPUT_DIR" "${VALID_SEED_SUBDIRS[@]}")

    # Clean up invalid files in all target directories
    for dir in "${target_dirs[@]}"; do
        if [ -d "$dir" ]; then
            find "$dir" -type f \( -name "*.profdata" -o -name "*.profraw" \) -size 0c -delete 2>/dev/null || true
            find "$dir" -type f -name "part_*.profdata" -delete 2>/dev/null || true
        fi
    done

    # Clean up tmpfs temp directories (based on whether tmpfs was used, not current USE_TMPFS value)
    if [ "$HAS_USED_TMPFS" -eq 1 ] && [ -d "$TMPFS_PROFRAW_DIR/$SUBDIR_NAME" ]; then
        echo "   🧹 Cleaning up tmpfs temp directory $TMPFS_PROFRAW_DIR/$SUBDIR_NAME ..."
        rm -rf "$TMPFS_PROFRAW_DIR/$SUBDIR_NAME" 2>/dev/null || true
        FREED_MB=$(df -m "$TMPFS_PROFRAW_DIR" 2>/dev/null | awk 'NR==2 {print $4}')
        if [ -n "$FREED_MB" ]; then
            echo "   ✅ tmpfs freed, current available: ${FREED_MB}MB"
        fi
    fi

    # Clean up temp file list
    rm -f "$VALID_DIRS_FILE" 2>/dev/null || true

    echo "✅ Cleanup completed"
}

trap cleanup_temp_files EXIT

echo -e "\n=== Starting coverage statistics process ===\n"

# -------------------------- Step 1: Compile driver --------------------------
echo "🚀 Step 1: Compiling fuzz driver..."
[ -f "$DRIVER_BIN" ] && rm -f "$DRIVER_BIN"

compile_output=$(eval "$CXX $COMPILE_PARAMS" 2>&1)
rc=$?
echo "$compile_output"

if [ $rc -ne 0 ] || [ ! -x "$DRIVER_BIN" ]; then
    echo "❌ Step 1 failed: driver compilation error"
    echo "   Compile command: $CXX $COMPILE_PARAMS"
    exit 1
fi
echo "✅ Step 1 completed: driver generated -> $DRIVER_BIN"

# -------------------------- Step 2: Initialize directory --------------------------
echo -e "\n🚀 Step 2: Initializing output directory..."
# Safely delete files under OUTPUT_DIR (handle spaces)
if [[ -n "$OUTPUT_DIR" && -d "$OUTPUT_DIR" && "$OUTPUT_DIR" = */coverage_output ]]; then
  # Use find+print0 to avoid space issues
  find "$OUTPUT_DIR" -mindepth 1 -maxdepth 1 -print0 | xargs -0 rm -rf -- 2>/dev/null || true
fi
mkdir -p "$OUTPUT_DIR"
echo "   ℹ️ Root directory -> $OUTPUT_DIR"

# Select root directory based on USE_TMPFS
if [ "$USE_TMPFS" -eq 1 ]; then
    # Clean old files under tmpfs first
    if [ -d "$TMPFS_PROFRAW_DIR/$SUBDIR_NAME" ]; then
        rm -rf "$TMPFS_PROFRAW_DIR/$SUBDIR_NAME"
    fi
    mkdir -p "$TMPFS_PROFRAW_DIR/$SUBDIR_NAME"
    SEED_SUBDIR="$TMPFS_PROFRAW_DIR/$SUBDIR_NAME"
    HAS_USED_TMPFS=1  # Mark as having used tmpfs
    echo "   ✅ Created tmpfs output subdirectory -> $SEED_SUBDIR (memory accelerated)"
else
    SEED_SUBDIR="$OUTPUT_DIR/$SUBDIR_NAME"
    mkdir -p "$SEED_SUBDIR"
    echo "   ✅ Created output subdirectory -> $SEED_SUBDIR (regular disk)"
fi

# Maintain VALID_SEED_SUBDIRS (also update file list)
VALID_SEED_SUBDIRS=("$SEED_SUBDIR")
echo "$SEED_SUBDIR" > "$VALID_DIRS_FILE"
echo "✅ Step 2 completed: output directory initialized"

# -------------------------- Step 3: Batch parallel seed execution --------------------------
echo -e "\n🚀 Step 3: Running all seeds in batch parallel..."
total_seed_count=0
total_timeout_count=0
total_processed=0
total_failed_seed_count=0

MAX_JOBS="${MAX_JOBS:-4}"
# Sanity check
if ! [[ "$MAX_JOBS" =~ ^[0-9]+$ ]]; then MAX_JOBS=1; fi
[ "$MAX_JOBS" -lt 1 ] && MAX_JOBS=1
echo "   ℹ️ Parallel jobs: $MAX_JOBS (CPU cores: $(nproc), can be overridden via MAX_JOBS env var)"

is_tmpfs_space_low() {
    if [ "$USE_TMPFS" -ne 1 ] || [ ! -d "$TMPFS_PROFRAW_DIR" ]; then
        return 1
    fi
    local available_mb
    available_mb=$(df -m "$TMPFS_PROFRAW_DIR" 2>/dev/null | awk 'NR==2 {print $4}')
    if [ -n "$available_mb" ] && [ "$available_mb" -lt "$TMPFS_LOW_THRESHOLD_MB" ]; then
        return 0
    fi
    return 1
}


ensure_profraw_dir() {
    local force_downgrade="${1:-0}"

    # Check tmpfs space or force downgrade
    if [ "$USE_TMPFS" -eq 1 ] && [ -d "$TMPFS_PROFRAW_DIR" ]; then
        local should_downgrade=0

        if [ "$force_downgrade" -eq 1 ]; then
            should_downgrade=1
        elif is_tmpfs_space_low; then
            should_downgrade=1
        fi

        if [ "$should_downgrade" -eq 1 ]; then
            if [ "$force_downgrade" -eq 1 ]; then
                echo "   ⚠️ Batch failed, downgrading to regular disk..."
            else
                echo "   ⚠️ tmpfs space insufficient (<${TMPFS_LOW_THRESHOLD_MB}MB), downgrading to regular disk..."
            fi

            USE_TMPFS=0
            DISK_SUBDIR="$OUTPUT_DIR/$SUBDIR_NAME"
            mkdir -p "$DISK_SUBDIR"

            # Append disk directory to VALID_SEED_SUBDIRS (keep existing tmpfs directories)
            local already_added=0
            for existing_dir in "${VALID_SEED_SUBDIRS[@]}"; do
                if [ "$existing_dir" = "$DISK_SUBDIR" ]; then
                    already_added=1
                    break
                fi
            done
            if [ "$already_added" -eq 0 ]; then
                VALID_SEED_SUBDIRS+=("$DISK_SUBDIR")
                # Also update file list
                echo "$DISK_SUBDIR" >> "$VALID_DIRS_FILE"
            fi
            SEED_SUBDIR="$DISK_SUBDIR"

            # No longer export array (use file instead), only export necessary scalar variables
            export USE_TMPFS SEED_SUBDIR DISK_SUBDIR
        fi
    fi
}

run_seed_file() {
    local seed_file="$1"
    local subdir_name="$2"
    local seed_subdir="$3"

    [ ! -f "$seed_file" ] || [ ! -s "$seed_file" ] && return

    local seed_basename
    seed_basename=$(basename "$seed_file" | sed 's/[[:space:]]/_/g')
    local profraw_path="$seed_subdir/${subdir_name}_${seed_basename}.profraw"

    local rc=0
    if [ "${USE_TIMEOUT}" -eq 1 ]; then
        timeout --kill-after=2s "${TIMEOUT_SEC}s" \
          env LLVM_PROFILE_FILE="$profraw_path" "$DRIVER_BIN" "$seed_file" >/dev/null 2>&1
        rc=$?
        if [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
            [ -f "$profraw_path" ] && [ ! -s "$profraw_path" ] && rm -f "$profraw_path"
            echo "TIMEOUT"  # Output timeout marker
            return
        fi
    else
        LLVM_PROFILE_FILE="$profraw_path" "$DRIVER_BIN" "$seed_file" >/dev/null 2>&1
        rc=$?
    fi

    if [ $rc -ne 0 ]; then
        [ -f "$profraw_path" ] && [ ! -s "$profraw_path" ] && rm -f "$profraw_path"
        return
    fi

    if [ -f "$profraw_path" ] && [ -s "$profraw_path" ]; then
        echo "$profraw_path"
    else
        [ -f "$profraw_path" ] && rm -f "$profraw_path"
    fi
}

export -f run_seed_file
export DRIVER_BIN USE_TIMEOUT TIMEOUT_SEC USE_TMPFS TMPFS_PROFRAW_DIR HAS_USED_TMPFS

echo -e "\n   📂 Processing seed directory: $SEED_PATH"
echo "   📌 Output to: $SEED_SUBDIR"

# Collect all seed files
mapfile -t all_seeds < <(find "$SEED_PATH" -maxdepth 1 -type f -size +0c)
total_seeds=${#all_seeds[@]}

if [ $total_seeds -eq 0 ]; then
    echo -e "\n❌ Step 3 failed: no valid seed files found"
    exit 1
fi

# -------------------------- Dry Run: Pre-run seeds --------------------------
perform_dry_run

# ========= Dynamically calculate BATCH_SIZE (10% of total seeds, ceil, at least 1) =========
BATCH_SIZE=$(( (total_seeds + 9) / 10 ))
[ "$BATCH_SIZE" -lt 1 ] && BATCH_SIZE=1

echo "   ℹ️ Total seeds: $total_seeds"
echo "   ℹ️ Batch size: $BATCH_SIZE seeds/batch (dynamically set to 10% of total seeds)"

# —— Step 3 total wall timeout (seconds), can be overridden via environment variable
STEP3_WALL_TIMEOUT="${STEP3_WALL_TIMEOUT:-2000}"
step3_start_ts=$(date +%s)
# Batch processing
batch_num=0
for ((i=0; i<total_seeds; i+=BATCH_SIZE)); do
    batch_num=$((batch_num + 1))
    batch_end=$((i + BATCH_SIZE))
    [ $batch_end -gt $total_seeds ] && batch_end=$total_seeds

    # Check tmpfs space before each batch
    ensure_profraw_dir

    echo -e "\n   📦 Processing batch $batch_num (seeds $((i+1))-$batch_end / $total_seeds)..."

    batch_seeds=("${all_seeds[@]:i:BATCH_SIZE}")

    now_ts=$(date +%s)
    remain=$(( STEP3_WALL_TIMEOUT - (now_ts - step3_start_ts) ))
    if [ "$remain" -le 0 ]; then
        echo -e "\n❌ Step 3 failed: exceeded total wall time ${STEP3_WALL_TIMEOUT}s, terminating early"
        exit 2
    fi

    seeds_to_run=("${batch_seeds[@]}")
    expected_count=${#batch_seeds[@]}
    batch_output=""
    batch_attempt=0

    while [ ${#seeds_to_run[@]} -gt 0 ]; do
        batch_attempt=$((batch_attempt + 1))
        echo "   📥 Attempt ${batch_attempt}: running ${#seeds_to_run[@]} seeds from batch $batch_num (output dir: $SEED_SUBDIR)"

        batch_output_file=$(mktemp)
        batch_pids=()
        declare -A pid_to_seed=()

        for seed_file in "${seeds_to_run[@]}"; do
            (run_seed_file "$seed_file" "$SUBDIR_NAME" "$SEED_SUBDIR" >>"$batch_output_file") &
            pid=$!
            batch_pids+=("$pid")
            pid_to_seed["$pid"]="$seed_file"
            while (( $(jobs -r -p | wc -l) >= MAX_JOBS )); do
                sleep 0.001
            done
        done

        failed_seeds=()
        last_rc=0
        for pid in "${batch_pids[@]}"; do
            if ! wait "$pid"; then
                last_rc=$?
                seed_for_pid="${pid_to_seed[$pid]:-}"
                if [ -n "$seed_for_pid" ]; then
                    failed_seeds+=("$seed_for_pid")
                fi
            fi
        done

        attempt_output=""
        if [ -s "$batch_output_file" ]; then
            attempt_output=$(<"$batch_output_file")
            if [ -n "$batch_output" ] && [ -n "$attempt_output" ]; then
                batch_output+=$'\n'"$attempt_output"
            elif [ -z "$batch_output" ]; then
                batch_output="$attempt_output"
            fi
        fi
        rm -f "$batch_output_file"

        attempt_timeout=0
        attempt_success=0
        if [ -n "$attempt_output" ]; then
            attempt_timeout=$(printf '%s\n' "$attempt_output" | grep -c "^TIMEOUT$" || true)
            attempt_success=$(printf '%s\n' "$attempt_output" | grep -c "\.profraw" || true)
        fi
        attempt_failed=${#failed_seeds[@]}
        echo "      Attempt ${batch_attempt} results: success $attempt_success, timeout $attempt_timeout, failed $attempt_failed / ${#seeds_to_run[@]}"

        if [ ${#failed_seeds[@]} -gt 0 ]; then
            if is_tmpfs_space_low; then
                echo "   ⚠️ Batch $batch_num attempt ${batch_attempt} has ${#failed_seeds[@]} failed seeds, tmpfs space low detected, downgrading to regular disk and retrying..."
                ensure_profraw_dir 1
                seeds_to_run=("${failed_seeds[@]}")
                continue
            fi

            echo "   ⚠️ Batch $batch_num attempt ${batch_attempt} still has ${#failed_seeds[@]} failed seeds, marking as invalid and skipping"
            total_failed_seed_count=$((total_failed_seed_count + ${#failed_seeds[@]}))
        fi

        break
    done

    batch_timeout=0
    batch_success=0
    if [ -n "$batch_output" ]; then
        batch_timeout=$(printf '%s\n' "$batch_output" | grep -c "^TIMEOUT$" || true)
        batch_success=$(printf '%s\n' "$batch_output" | grep -c "\.profraw" || true)
    fi
    batch_failed=$((expected_count - batch_success - batch_timeout))
    if [ $batch_failed -lt 0 ]; then
        batch_failed=0
    fi

    total_timeout_count=$((total_timeout_count + batch_timeout))
    total_seed_count=$((total_seed_count + batch_success))
    total_processed=$((total_processed + batch_end - i))

    echo "      📊 Final batch results: success $batch_success, timeout $batch_timeout, failed $batch_failed"
    echo "      📈 Cumulative results: success $total_seed_count, timeout $total_timeout_count, processed $total_processed / $total_seeds"

    # Check timeout ratio (start checking after processing at least 50 seeds)
    if [ "${USE_TIMEOUT}" -eq 1 ] && [ "$total_processed" -ge 50 ]; then
        timeout_percentage=$((total_timeout_count * 100 / total_processed))
        echo "      Current timeout percentage: ${timeout_percentage}%"

        if [ "$timeout_percentage" -ge "$TIMEOUT_PERCENTAGE_THRESHOLD" ]; then
            echo -e "\n❌ Step 3 failed: timeout percentage (${timeout_percentage}%) exceeds threshold (${TIMEOUT_PERCENTAGE_THRESHOLD}%), terminating early"
            echo "   Processed $total_processed seeds, $total_timeout_count timeouts, $total_seed_count successes"
            exit 2  # Exit code 2 indicates timeout abandonment
        fi
    fi
done

echo -e "\n   ✅ Final statistics: processed $total_processed, success $total_seed_count, timeout $total_timeout_count"
echo "   Invalid/failed seeds: $total_failed_seed_count"

[ $total_seed_count -eq 0 ] && { echo -e "\n❌ Step 3 failed: no valid profraw"; exit 1; }
echo -e "\n✅ Step 3 completed: generated $total_seed_count profraw files"

# -------------------------- Step 4: Chunk merge profraw -> total_profdata --------------------------
echo -e "\n🚀 Step 4: Chunk merging profraw -> total_profdata..."

# profdata merge threads config
PROFDATA_THREADS="${PROFDATA_THREADS:-$MAX_JOBS}"
if ! [[ "$PROFDATA_THREADS" =~ ^[0-9]+$ ]]; then PROFDATA_THREADS=1; fi
[ "$PROFDATA_THREADS" -lt 1 ] && PROFDATA_THREADS=1
echo "   ℹ️ profdata merge threads: $PROFDATA_THREADS"

# Collect all valid profraw files (from all valid directories)
# Read directories from file instead of array
declare -a all_profraw=()
total_profraw=0

if [ -f "$VALID_DIRS_FILE" ]; then
    while IFS= read -r dir; do
        if [ -n "$dir" ] && [ -d "$dir" ]; then
            mapfile -t dir_profraw < <(find "$dir" -type f -name "*.profraw" -size +0c)
            dir_count=${#dir_profraw[@]}
            if [ $dir_count -gt 0 ]; then
                all_profraw+=("${dir_profraw[@]}")
                total_profraw=$((total_profraw + dir_count))
                echo "   ℹ️ Directory $dir: found $dir_count profraw"
            fi
        fi
    done < "$VALID_DIRS_FILE"
else
    # Fallback: use array if file doesn't exist
    for dir in "${VALID_SEED_SUBDIRS[@]}"; do
        if [ -d "$dir" ]; then
            mapfile -t dir_profraw < <(find "$dir" -type f -name "*.profraw" -size +0c)
            dir_count=${#dir_profraw[@]}
            if [ $dir_count -gt 0 ]; then
                all_profraw+=("${dir_profraw[@]}")
                total_profraw=$((total_profraw + dir_count))
                echo "   ℹ️ Directory $dir: found $dir_count profraw"
            fi
        fi
    done
fi

if [ $total_profraw -eq 0 ]; then
    echo "❌ Step 4 failed: no valid profraw files found"
    exit 1
fi

echo "   ℹ️ Found $total_profraw valid profraw files"

# Calculate chunk size (10%, minimum 50/chunk, avoid too many small chunks causing merge overhead)
PROFRAW_CHUNK_SIZE=$(( (total_profraw + 9) / 10 ))
[ "$PROFRAW_CHUNK_SIZE" -lt 50 ] && PROFRAW_CHUNK_SIZE=50  # At least 50/chunk
[ "$PROFRAW_CHUNK_SIZE" -gt "$total_profraw" ] && PROFRAW_CHUNK_SIZE="$total_profraw"  # Not exceeding total
echo "   ℹ️ Chunk size: $PROFRAW_CHUNK_SIZE profraw/chunk (dynamic optimization: 10% and at least 50)"

# Chunk merge profraw -> part_N.profdata
declare -a PART_PROFDATA_LIST=()
chunk_num=0

for ((i=0; i<total_profraw; i+=PROFRAW_CHUNK_SIZE)); do
    chunk_num=$((chunk_num + 1))
    chunk_end=$((i + PROFRAW_CHUNK_SIZE))
    [ $chunk_end -gt $total_profraw ] && chunk_end=$total_profraw

    part_profdata="$OUTPUT_DIR/part_${chunk_num}.profdata"
    echo -e "\n   📦 Merging chunk $chunk_num (profraw $((i+1))-$chunk_end / $total_profraw) -> $part_profdata"

    # Get profraw files for current chunk
    chunk_profraw=("${all_profraw[@]:i:PROFRAW_CHUNK_SIZE}")

    # Use response file to avoid ARG_MAX and space issues
    chunk_list=$(mktemp)
    printf '%s\n' "${chunk_profraw[@]}" > "$chunk_list"

    # Merge current chunk (serial, but internally multi-threaded)
    llvm-profdata merge --output="$part_profdata" --num-threads="$PROFDATA_THREADS" @"$chunk_list" 2>&1
    rc=$?
    rm -f "$chunk_list"

    if [ $rc -eq 0 ] && [ -s "$part_profdata" ]; then
        PART_PROFDATA_LIST+=("$part_profdata")
        echo "      ✅ Chunk $chunk_num merged successfully"
    else
        echo "      ❌ Chunk $chunk_num merge failed"
        [ -f "$part_profdata" ] && rm -f "$part_profdata"
    fi
done

if [ ${#PART_PROFDATA_LIST[@]} -eq 0 ]; then
    echo -e "\n❌ Step 4 failed: no successfully merged chunk profdata"
    exit 1
fi

echo -e "\n   ℹ️ Successfully merged ${#PART_PROFDATA_LIST[@]} chunk profdata"

# Merge all part_*.profdata -> coverage_total.profdata
total_profdata="$OUTPUT_DIR/coverage_total.profdata"
echo "   📦 Final merge: ${#PART_PROFDATA_LIST[@]} chunks -> $total_profdata"

# Use response file to avoid ARG_MAX and space issues
final_list=$(mktemp)
printf '%s\n' "${PART_PROFDATA_LIST[@]}" > "$final_list"

llvm-profdata merge --output="$total_profdata" --num-threads="$PROFDATA_THREADS" @"$final_list" 2>&1
rc=$?
rm -f "$final_list"

if [ $rc -ne 0 ] || [ ! -s "$total_profdata" ]; then
    echo "❌ Step 4 failed: final profdata merge error"
    exit 1
fi

echo "✅ Step 4 completed: total profdata -> $total_profdata"

# -------------------------- Step 5: Generate LCOV info report --------------------------
echo -e "\n🚀 Step 5: Generating LCOV info report..."
lcov_info_report="$OUTPUT_DIR/coverage_total.info"
llvm-cov export \
    --format=lcov \
    --show-branch-summary \
    --show-region-summary \
    --show-instantiation-summary \
    "$DRIVER_BIN" \
    -instr-profile="$total_profdata" > "$lcov_info_report" || {
    echo "❌ Step 5 failed: LCOV info report generation error"
    exit 1
}
echo "✅ Step 5 completed: LCOV info report -> $lcov_info_report"

# -------------------------- Summary --------------------------
echo -e "\n=== Full process completed! ==="
echo "   Total profdata: $total_profdata"
echo "   LCOV info report: $lcov_info_report"

# -------------------------- Cleanup temporary subdirectories --------------------------
echo -e "\n🧹 Step 6: Cleaning up temporary files..."

# Iterate VALID_SEED_SUBDIRS to delete all temp directories
# Prefer file list first
if [ -f "$VALID_DIRS_FILE" ]; then
    while IFS= read -r dir; do
        if [ -n "$dir" ] && [ -d "$dir" ]; then
            rm -rf "$dir"
            # Distinguish log messages based on directory location
            if [[ "$dir" == "$TMPFS_PROFRAW_DIR"* ]]; then
                echo "   ✅ Deleted tmpfs temp directory $dir"
            else
                echo "   ✅ Deleted temp directory $dir"
            fi
        fi
    done < "$VALID_DIRS_FILE"
else
    # Fallback: use array if file doesn't exist
    for dir in "${VALID_SEED_SUBDIRS[@]}"; do
        if [ -d "$dir" ]; then
            rm -rf "$dir"
            # Distinguish log messages based on directory location
            if [[ "$dir" == "$TMPFS_PROFRAW_DIR"* ]]; then
                echo "   ✅ Deleted tmpfs temp directory $dir"
            else
                echo "   ✅ Deleted temp directory $dir"
            fi
        fi
    done
fi

# If tmpfs was used but not cleaned (downgrade case), ensure cleanup
if [ "$HAS_USED_TMPFS" -eq 1 ] && [ -d "$TMPFS_PROFRAW_DIR/$SUBDIR_NAME" ]; then
    echo "   ✅ Cleaning up leftover tmpfs directory $TMPFS_PROFRAW_DIR/$SUBDIR_NAME"
    rm -rf "$TMPFS_PROFRAW_DIR/$SUBDIR_NAME"
fi

# part_*.profdata will be cleaned in cleanup_temp_files() via trap
echo "   ℹ️ Note: zero-byte files are cleaned during trap cleanup to prevent residue"
echo "✅ Step 6 completed: temporary files cleaned"
