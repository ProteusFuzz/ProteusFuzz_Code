#!/bin/bash
set -euo pipefail

# ==================== Configuration ====================
BASE_DIR="/root/cov_fuzz/database/pugixml/latest"
UTILS_DIR="/root/cov_fuzz/database/utils/pugixml/latest"

COV_DIR="$UTILS_DIR/cov"
DRIVER_BIN="$BASE_DIR/out/fuzz_driver/cov_synthesized_driver"

MERGED_PROFDATA="$COV_DIR/merged.profdata"
LCOV_REPORT="$COV_DIR/coverage_full.info"
JSON_REPORT="$COV_DIR/coverage_summary.json"
# ===============================================

# Check if jq is installed
if ! command -v jq &> /dev/null; then
    echo "❌ Error: 'jq' command not found. It is required for generating JSON reports."
    echo "   Please install jq first (e.g., sudo apt-get install jq)"
    exit 1
fi

mkdir -p "$COV_DIR"

echo "🚀 Step 1: Merge all .profdata → $MERGED_PROFDATA"
llvm-profdata merge -sparse $(find "$COV_DIR" -name "*.profdata") -o "$MERGED_PROFDATA"

echo "✅ profdata merge completed"


# ============================================================================
# 🚀 Step 2: Generate JSON summary report → $JSON_REPORT
# ============================================================================
echo "🚀 Step 2: Generate JSON summary report → $JSON_REPORT"
llvm-cov export \
  --summary-only \
  "$DRIVER_BIN" \
  -instr-profile="$MERGED_PROFDATA" | \
jq '
  # Step 1: Filter out unwanted files and store in $filtered_files for reuse
  ( .data[0].files | map(select(.filename | contains("/synthesized/") | not)) ) as $filtered_files |

  # Step 2: Create detailed entries for each file based on filtered file list
  ( $filtered_files | map({
      key: .filename,
      value: {
        line: .summary.lines.covered,
        line_all: .summary.lines.count,
        branch: .summary.branches.covered,
        branch_all: .summary.branches.count,
        function: .summary.functions.covered,
        function_all: .summary.functions.count
      }
    }) | from_entries
  ) as $files_summary |

  # Step 3: Manually calculate new Summary, only counting data from $filtered_files
  {
    "Summary": {
      line:         ($filtered_files | map(.summary.lines.covered) | add),
      line_all:     ($filtered_files | map(.summary.lines.count) | add),
      branch:       ($filtered_files | map(.summary.branches.covered) | add),
      branch_all:   ($filtered_files | map(.summary.branches.count) | add),
      function:     ($filtered_files | map(.summary.functions.covered) | add),
      function_all: ($filtered_files | map(.summary.functions.count) | add)
    }
  } as $calculated_summary |

  # Step 4: Merge file details and manually calculated Summary
  $files_summary + $calculated_summary
' > "$JSON_REPORT"

echo "✅ JSON report generated: $JSON_REPORT"


# ============================================================================
# 🚀 Step 3: Generate LCOV report → $LCOV_REPORT
# ============================================================================
echo "🚀 Step 3: Generate LCOV report → $LCOV_REPORT"
llvm-cov export \
  --format=lcov \
  --show-branch-summary \
  --show-region-summary \
  --show-instantiation-summary \
  "$DRIVER_BIN" \
  -instr-profile="$MERGED_PROFDATA" > "$LCOV_REPORT"

echo "✅ LCOV report generated: $LCOV_REPORT"

echo -e "\n🎉 All steps completed!"