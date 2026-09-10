#!/bin/bash

# Script to run fuzz driver on all seeds in a directory (recursively), generate and merge profraw files,
# merge with an existing profdata, and generate LCOV report.

# Usage: ./generate_lcov.sh <driver_path> <seeds_dir> <existing_profdata> <binary_for_cov> <source_dir> <output_dir>
# - driver_path: Path to the fuzz driver executable (e.g., /path/to/aflpp_synthesized_driver)
# - seeds_dir: Directory containing seed files (e.g., /root/cov_fuzz/database/pugixml/seed)
# - existing_profdata: Path to the existing profdata file to merge with (e.g., /path/to/existing.profdata)
# - binary_for_cov: Path to the instrumented binary for coverage (e.g., /root/cov_fuzz/database/pugixml/latest/bin_cov/pugixml)
# - source_dir: Directory containing source files for coverage report (e.g., /root/cov_fuzz/database/pugixml/latest/code)
# - output_dir: Directory to store output files (profdata, lcov, html report)

set -e  # Exit on error
set -u  # Treat unset variables as error

# Check if all arguments are provided
if [ "$#" -ne 6 ]; then
    echo "Usage: $0 <driver_path> <seeds_dir> <existing_profdata> <binary_for_cov> <source_dir> <output_dir>"
    exit 1
fi

DRIVER_PATH="$1"
SEEDS_DIR="$2"
EXISTING_PROFDATA="$3"
BINARY_FOR_COV="$4"
SOURCE_DIR="$5"
OUTPUT_DIR="$6"

# Create output directory if it doesn't exist
mkdir -p "$OUTPUT_DIR"
PROFRAW_DIR="$OUTPUT_DIR/profraw"
mkdir -p "$PROFRAW_DIR"

# Check if tools are available
command -v llvm-profdata >/dev/null 2>&1 || { echo "llvm-profdata not found. Install LLVM tools."; exit 1; }
command -v llvm-cov >/dev/null 2>&1 || { echo "llvm-cov not found. Install LLVM tools."; exit 1; }
command -v genhtml >/dev/null 2>&1 || { echo "genhtml not found. Install lcov package."; exit 1; }

echo "Step 1: Running driver on all seeds in $SEEDS_DIR (recursively)..."

# Use find to recursively get all files in seeds_dir
while IFS= read -r -d '' seed; do
    if [ -f "$seed" ]; then
        seed_name=$(basename "$seed")
        profraw_file="$PROFRAW_DIR/${seed_name}.profraw"
        
        echo "Processing seed: $seed_name"
        LLVM_PROFILE_FILE="$profraw_file" "$DRIVER_PATH" "$seed" >/dev/null 2>&1 || echo "Warning: Driver execution failed for $seed_name"
    fi
done < <(find "$SEEDS_DIR" -type f -print0)

echo "Step 2: Merging all profraw files..."

NEW_PROFDATA="$OUTPUT_DIR/new.profdata"
llvm-profdata merge -sparse "$PROFRAW_DIR"/*.profraw -o "$NEW_PROFDATA" || { echo "Failed to merge profraw files."; exit 1; }

echo "Step 3: Merging new profdata with existing profdata ($EXISTING_PROFDATA)..."

FINAL_PROFDATA="$OUTPUT_DIR/final.profdata"
llvm-profdata merge -sparse "$NEW_PROFDATA" "$EXISTING_PROFDATA" -o "$FINAL_PROFDATA" || { echo "Failed to merge profdata."; exit 1; }

echo "Step 4: Generating LCOV report..."

# Automatically find the first executable binary in BINARY_FOR_COV directory
BINARY=$(find "$BINARY_FOR_COV" -type f -executable | head -n 1)
if [ -z "$BINARY" ]; then
    echo "Error: No executable binary found in $BINARY_FOR_COV"
    exit 1
fi
echo "Using binary: $BINARY"

LCOV_FILE="$OUTPUT_DIR/coverage.lcov"
llvm-cov export -format=lcov -instr-profile="$FINAL_PROFDATA" "$BINARY" --ignore-filename-regex="/usr/.*" > "$LCOV_FILE" || { echo "Failed to generate lcov file."; exit 1; }

echo "Step 5: Generating HTML report from LCOV..."

HTML_OUTPUT_DIR="$OUTPUT_DIR/html_report"
# Adjust SOURCE_PREFIX to include all source files
SOURCE_PREFIX="/root/cov_fuzz/database/pugixml/latest/code"
genhtml "$LCOV_FILE" -o "$HTML_OUTPUT_DIR" --legend --title "Coverage Report" --prefix "$SOURCE_PREFIX" || { echo "Failed to generate HTML report."; exit 1; }

echo "Done! LCOV file: $LCOV_FILE"
echo "HTML report: $HTML_OUTPUT_DIR/index.html"