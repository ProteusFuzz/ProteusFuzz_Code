#!/usr/bin/env bash
set -uo pipefail

# ========= Configuration =========
SRC_DIR="$1"
SEED_FILE="$2"

DRIVER_BIN="$SRC_DIR/cov/cov_synthesized_driver"
BASE_OUT="$SRC_DIR/cov/coverage_output"

# ========= Per-seed timeout (seconds) =========
TIMEOUT_SEC="${TIMEOUT_SEC:-120}"
if command -v timeout >/dev/null 2>&1; then
  USE_TIMEOUT=1
  echo "⏱️  Per-seed run timeout: ${TIMEOUT_SEC}s (using GNU timeout)"
else
  USE_TIMEOUT=0
  echo "⚠️  'timeout' not found; no timeout will be applied (install coreutils or busybox timeout)"
fi

# ========= Validate input =========
if [ -z "${SRC_DIR:-}" ] || [ -z "${SEED_FILE:-}" ]; then
  echo "❌ Usage: $0 <SRC_DIR> <SEED_FILE>"
  exit 1
fi

if [ ! -x "$DRIVER_BIN" ]; then
  echo "❌ Executable driver not found: $DRIVER_BIN"
  echo "   Please ensure you have generated cov_synthesized_driver under $SRC_DIR/cov"
  exit 1
fi

if [ ! -f "$SEED_FILE" ]; then
  echo "❌ Seed file does not exist: $SEED_FILE"
  exit 1
fi

echo -e "=== Starting single-seed coverage collection ===\n"

# -------------------------- Step 1: Initialize output directory (one subdir per seed) --------------------------
echo "🚀 Step 1: Initialize output directory..."
mkdir -p "$BASE_OUT"
seed_base="$(basename "$SEED_FILE" | sed 's/[[:space:]]/_/g')"
OUTPUT_DIR="$BASE_OUT/$seed_base"
rm -rf "$OUTPUT_DIR"
mkdir -p "$OUTPUT_DIR"
echo "   ℹ️ Output directory → $OUTPUT_DIR"
echo "✅ Step 1 complete"

# -------------------------- Step 2: Run single seed and generate profraw --------------------------
echo -e "\n🚀 Step 2: Run seed and generate .profraw..."
profraw_path="$OUTPUT_DIR/${seed_base}.profraw"

rc=0
if [ "${USE_TIMEOUT}" -eq 1 ]; then
  timeout --kill-after=2s "${TIMEOUT_SEC}s" \
    env LLVM_PROFILE_FILE="$profraw_path" "$DRIVER_BIN" "$SEED_FILE" >/dev/null 2>&1
  rc=$?
  if [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
    # Timeout/killed; remove empty output file if produced
    [ -f "$profraw_path" ] && [ ! -s "$profraw_path" ] && rm -f "$profraw_path"
    echo "   ⚠️  Run timed out/killed (rc=$rc); not fatal, but may produce no coverage"
  fi
else
  LLVM_PROFILE_FILE="$profraw_path" "$DRIVER_BIN" "$SEED_FILE" >/dev/null 2>&1
  rc=$?
fi

if [ ! -s "$profraw_path" ]; then
  echo "❌ No valid .profraw generated (missing or empty): $profraw_path"
  exit 1
fi
echo "✅ Step 2 complete: $profraw_path"

# -------------------------- Step 3: Merge total profdata --------------------------
echo -e "\n🚀 Step 3: Generate total .profdata..."
total_profdata="$OUTPUT_DIR/coverage_total.profdata"
llvm-profdata merge --output="$total_profdata" "$profraw_path" 2>&1
if [ $? -ne 0 ] || [ ! -s "$total_profdata" ]; then
  echo "❌ Failed to generate .profdata"
  exit 1
fi
echo "✅ Step 3 complete: $total_profdata"

# -------------------------- Step 4: Generate LCOV info report --------------------------
echo -e "\n🚀 Step 4: Generate LCOV info report..."
lcov_info_report="$OUTPUT_DIR/coverage_total.info"
llvm-cov export \
  --format=lcov \
  --show-branch-summary \
  --show-region-summary \
  --show-instantiation-summary \
  "$DRIVER_BIN" \
  -instr-profile="$total_profdata" > "$lcov_info_report" || {
  echo "❌ Failed to generate LCOV info report"
  exit 1
}
echo "✅ Step 4 complete: $lcov_info_report"

# -------------------------- Step 5: Clean files in subdirectory --------------------------
# Delete other intermediates (.profraw/.profdata, etc.)
find "$OUTPUT_DIR" -mindepth 1 -maxdepth 1 -type f \
    ! -name 'coverage_total.info' \
    ! -path '*/seed_llm_prompts/*' \
    -delete

# -------------------------- Summary --------------------------
echo -e "\n=== All steps complete! ==="
echo "   LCOV info: $lcov_info_report"
