#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Main entry module
Handles command line arguments and orchestrates the entire workflow
"""

import os
import sys
import json
from typing import List, Dict

os.environ.setdefault("ENABLE_HARNESS_PROMPT_EXTRACTION", "true")
os.environ.setdefault("ENABLE_HARNESS_RESULT_EXTRACTION", "true")
from .config import (
    get_driver_language,
    get_file_extension,
    get_language_display_name,
    DriverLanguage
)
from .llm_client import LLMClient
from .data_extractor import extract_uncovered_line_info
from .chain_processor import filter_called_apis_by_chain
from .driver_reader import read_single_driver_code
from .uncovered_context import (
    find_prompt_example,
    load_reason_json,
)


def sanitize_mode(driver_path: str, compile_error_json: str, driver_lang: DriverLanguage):
    """
    Sanitize mode: Fix driver code with compilation errors

    :param driver_path: Driver file path
    :param compile_error_json: Compilation error JSON string
    :param driver_lang: Driver language
    """
    compile_error = json.loads(compile_error_json)

    with open(driver_path, "r", encoding="utf-8") as f:
        driver_code = f.read()

    client = LLMClient()
    llm_result = client.sanitize_driver(driver_code, compile_error, driver_lang)

    if llm_result and "fuzz_driver_code" in llm_result:
        fixed_code = llm_result["fuzz_driver_code"]
        with open(driver_path, "w", encoding="utf-8") as f:
            f.write(fixed_code)
        print(f"✅ Driver code sanitized and saved to: {driver_path}")
        sys.exit(0)
    else:
        print(f"❌ LLM did not return valid sanitized code")
        sys.exit(1)


def extract_driver_from_first_chain_function(
    filtered_called_apis: List[Dict],
    driver_lang: DriverLanguage
) -> str:
    """
    Extract valid driver code from the first function in the call chain

    :param filtered_called_apis: Filtered API list
    :param driver_lang: Driver language
    :return: Driver code string or "No valid driver example"
    """
    print(f"\n🔥 Extracting valid driver code from first function in call chain only...")
    matched_fuzz_driver = "No valid driver example"

    if filtered_called_apis:
        # Get info from first function in call chain
        first_chain_func = filtered_called_apis[0]
        first_func_name = first_chain_func.get("function", "unknown function")
        driver_paths = first_chain_func.get("matched_fuzz_drivers", [])
        print(f"  First function in call chain: {first_func_name}, driver path list length: {len(driver_paths)}")

        # Iterate through driver paths for this function, take first valid path
        for path in driver_paths:
            driver_code = read_single_driver_code(path, driver_lang)
            if driver_code:
                matched_fuzz_driver = driver_code
                print(f"✅ Successfully extracted driver code from first function in call chain (source: {path})")
                break

        if matched_fuzz_driver == "No valid driver example":
            print(f"⚠️ First function in call chain {first_func_name} has no valid driver path")
    else:
        print(f"⚠️ No filtered chain function info, cannot extract driver")

    return matched_fuzz_driver


def generate_mode(
    line_to_extract: str,
    json_input_file: str,
    chain_index: int,
    cli_source_file: str,
    driver_lang: DriverLanguage
):
    """
    Generate mode: Generate new fuzz driver

    :param line_to_extract: Target line number
    :param json_input_file: JSON data file path
    :param chain_index: Call chain index
    :param cli_source_file: Source file path
    :param driver_lang: Driver language
    """
    file_extension = get_file_extension(driver_lang)
    lang_display = get_language_display_name(driver_lang)

    # 1. Extract block info for uncovered line
    vars_for_prompt = extract_uncovered_line_info(json_input_file, line_to_extract, cli_source_file)
    if not vars_for_prompt:
        print(f"❌ No function entry containing line {line_to_extract} found in file '{cli_source_file}', exiting script")
        sys.exit(1)

    if len(vars_for_prompt) > 1:
        print(f"⚠️ Warning: Found {len(vars_for_prompt)} matching blocks, will only use the first one.")

    target_block = vars_for_prompt[0]
    location_function = target_block["location_function"]
    calling_functions_details = target_block.get("calling_functions_details", [])
    normal_functions_details = target_block.get("normal_functions_details", [])
    api_call_chains = target_block.get("api_call_chains", [])

    print(f"\n📋 Found {len(api_call_chains)} call chains (in order):")
    for i, c in enumerate(api_call_chains):
        print(f"  [{i}] {c}")

    # 2. Check if it's a self-calling API
    is_self_api_chain = (
        chain_index == 0 and
        len(api_call_chains) > 0 and
        "->" not in api_call_chains[0]
    )

    if is_self_api_chain:
        # Chain is the function itself
        selected_chain_str = location_function.get("function")
        selected_chain = [selected_chain_str]
        print(f"\n🔗 Detected depth 0 call chain. Target function itself is an API.")
    else:
        # Handle other call chains normally
        if chain_index < 0 or chain_index >= len(api_call_chains):
            print(f"❌ Specified call chain index {chain_index} out of range (0..{max(0, len(api_call_chains)-1)}), exiting")
            sys.exit(1)
        selected_chain_str = api_call_chains[chain_index]
        selected_chain = [s.strip() for s in selected_chain_str.split("->") if s.strip()]

    print(f"\n🔗 Selected call chain (index {chain_index}): {selected_chain_str}")
    print(f"    Parsed components: {selected_chain}")

    # 3. Strictly filter function info by call chain position
    print(f"\n📋 Strictly building function info by call chain position (head→calling, middle→normal, tail→target function)...")
    filtered_called_apis = filter_called_apis_by_chain(
        selected_chain, calling_functions_details, normal_functions_details, location_function
    )
    if not filtered_called_apis:
        print("⚠️ No valid chain function info after filtering, LLM call may fail")
    else:
        print(f"✅ Built {len(filtered_called_apis)} chain function/API info entries (in chain order)")

    # 4. Extract driver example
    matched_fuzz_driver = extract_driver_from_first_chain_function(filtered_called_apis, driver_lang)

    prompt_root = os.environ.get("UNCOVERED_PROMPT_DIR", "").strip()
    reason_root = os.environ.get("UNCOVERED_REASON_DIR", "").strip()
    skip_dirs_env = os.environ.get("UNCOVERED_REASON_SKIP_DIRS", "")
    skip_dirs = [item.strip() for item in skip_dirs_env.split(":") if item.strip()]

    # Optional: Pass block index for precise matching in case of naming conflicts
    block_idx_env = os.environ.get("UNCOVERED_BLOCK_IDX", "").strip()
    block_idx_for_lookup = None
    if block_idx_env:
        try:
            block_idx_for_lookup = int(block_idx_env)
        except ValueError:
            print(f"⚠️ Cannot parse UNCOVERED_BLOCK_IDX='{block_idx_env}', will use wildcard matching")

    uncovered_reason = None

    reason_hint = None

    if prompt_root:
        driver_from_prompt, prompt_dir, reason_hint = find_prompt_example(
            prompt_root,
            location_function.get("function", ""),
            chain_index,
            block_idx=block_idx_for_lookup,
        )
        if driver_from_prompt:
            matched_fuzz_driver = driver_from_prompt
            if prompt_dir:
                print(f"✅ Got Driver Example 1 from {prompt_dir} as example driver")
        else:
            print("ℹ️ Could not match corresponding chain's Driver Example 1 in UNCOVERED_PROMPT_DIR, continuing with default example")

    if reason_root:
        reason_payload, reason_path = load_reason_json(
            reason_root,
            location_function.get("function", ""),
            chain_index,
            skip_dirs,
            reason_hint,
            block_idx=block_idx_for_lookup,
        )
        if reason_payload:
            uncovered_reason = reason_payload
            print(f"✅ Loaded uncovered reason JSON from {reason_path}")
        else:
            print("ℹ️ Could not find suitable uncovered reason JSON in UNCOVERED_REASON_DIR or it's in a skipped directory")

    # 5. Extract context information
    composite_definitions = []
    typedef_definitions = []
    used_composites = []
    used_typedefs = []
    comprehender_info = ""
    if filtered_called_apis:
        first_api = filtered_called_apis[0]
        composite_definitions = first_api.get("composite_definitions", [])
        typedef_definitions = first_api.get("typedef_definitions", [])
        used_composites = first_api.get("used_composites", [])
        used_typedefs = first_api.get("used_typedefs", [])
        comprehender_info = first_api.get("comprehender_info", "")

    print(f"\n🔧 Context info prepared (composite types: {len(composite_definitions)}, type aliases: {len(typedef_definitions)}, used composite types: {len(used_composites)}, used type aliases: {len(used_typedefs)})")

    # 6. Call LLM to generate fuzz driver
    print(f"\n🚀 Starting LLM call to generate {lang_display} fuzz driver...")
    client = LLMClient()
    llm_result = client.generate_driver(
        location_function, filtered_called_apis,
        composite_definitions, typedef_definitions, used_composites, used_typedefs, comprehender_info, matched_fuzz_driver,
        driver_lang,
        used_chain_index=chain_index, call_chain_str=selected_chain_str,
        uncovered_reason=uncovered_reason
    )

    # 7. Save generated fuzz driver
    if llm_result and "fuzz_driver_code" in llm_result:
        driver_code = llm_result["fuzz_driver_code"]
        target_func = llm_result.get("target_function", "unknown_target")
        safe_api_name = filtered_called_apis[0].get("function", "unknown_api") if filtered_called_apis else "noapi"
        safe_api_name = "".join(c if c.isalnum() or c in ('_', '-') else '_' for c in safe_api_name)

        # Use extension determined by language type
        driver_filename = f"driver_{target_func}_{safe_api_name}_chain{chain_index}{file_extension}"

        with open(driver_filename, "w", encoding="utf-8") as f:
            f.write(driver_code)
        print(f"\n✅ Fuzz driver saved to: {driver_filename}")
    else:
        print(f"\n❌ LLM did not return valid fuzz driver code")


def main():
    """Main entry function"""
    # Get driver language type
    driver_lang = get_driver_language()
    file_extension = get_file_extension(driver_lang)
    lang_display = get_language_display_name(driver_lang)
    print(f"🔧 Will generate {lang_display} driver file (extension: {file_extension})\n")

    # Parse command line arguments
    if len(sys.argv) > 1 and sys.argv[1] == "--sanitize":
        # Sanitize mode
        if len(sys.argv) != 4:
            print(f"Usage (sanitize mode): python -m harness_generator.main --sanitize <driver_file_path> <compile_error_JSON_string>")
            sys.exit(1)
        driver_path = sys.argv[2]
        compile_error_json = sys.argv[3]
        sanitize_mode(driver_path, compile_error_json, driver_lang)
    else:
        # Generate mode
        if len(sys.argv) != 5:
            print(f"Usage: python -m harness_generator.main <target_line_number> <JSON_file_path> <call_chain_index> <source_file_path>")
            print(f"Example: python -m harness_generator.main 37 get_info_for_LLM.json 0 /path/to/ares_cancel.c")
            sys.exit(1)

        line_to_extract = sys.argv[1]
        json_input_file = sys.argv[2]
        try:
            chain_index = int(sys.argv[3])
        except ValueError:
            print("❌ Third argument must be an integer (call chain index)", file=sys.stderr)
            sys.exit(1)
        cli_source_file = sys.argv[4]

        generate_mode(line_to_extract, json_input_file, chain_index, cli_source_file, driver_lang)


if __name__ == "__main__":
    main()
