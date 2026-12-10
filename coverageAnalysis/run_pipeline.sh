#!/bin/bash

# ==============================================================================
#  Coverage and static analysis pipeline runner
# ==============================================================================
set -e
set -o pipefail

print_step() {
  echo ""
  echo "=============================================================================="
  echo "=> Step $1: $2"
  echo "=============================================================================="
  echo ""
}

print_step "0" "Fix source path mappings in compile_commands.json..."
python3 fix_compile_commands_paths.py
echo "✅ Step 0 [fix_compile_commands_paths.py] completed successfully."

print_step "1" "Extract uncovered line numbers from the LCOV report..."
python3 lcov_uncovered.py
echo "✅ Step 1 [lcov_uncovered.py] completed successfully."

print_step "2" "Get line ranges for each function from meta.json..."
python3 get_functions.py
echo "✅ Step 2 [get_functions.py] completed successfully."

# 3–5 chains per target function is most efficient; avoid exceeding 8 in extreme cases
print_step "3" "Trace API call chains for uncovered functions..."
python3 api_chains_main.py --max-chains-per-func 5 "$@"
echo "✅ Step 3 [api_chains_final_depth_n.py] completed successfully."

print_step "4" "Merge function blocks, source code, and call chain data..."
python3 process_blocks_depth_n.py
echo "✅ Step 4 [process_blocks_depth_n.py] completed successfully."

print_step "5" "Analyze functions and match corresponding fuzz driver paths..."
python3 function_analyzer.py
echo "✅ Step 5 [function_analyzer.py] completed successfully."

print_step "6" "Generate the final JSON knowledge base for LLM usage..."
python3 get_info_for_LLM.py
echo "✅ Step 6 [get_info_for_LLM.py] completed successfully."

echo ""
echo "=============================================================================="
echo "🎉🎉🎉 All steps completed successfully! 🎉🎉🎉"
echo "Final analysis results are generated in the output directory configured in config.toml."
echo "=============================================================================="
echo ""
