#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Main entry module
Handles command-line arguments and orchestrates the entire workflow
"""

import sys
import json
from typing import List, Dict

# Import LLM monitor (if enabled via environment variable)
try:
    from safe_llm_monitor import install_safe_llm_monitor
    install_safe_llm_monitor()
except ImportError:
    pass

from harness_generator.config import (
    get_driver_language,
    get_file_extension,
    get_language_display_name,
    DriverLanguage
)
from harness_generator.llm_client import LLMClient
from harness_generator.data_extractor import extract_uncovered_line_info
from harness_generator.chain_processor import filter_called_apis_by_chain
from harness_generator.driver_reader import read_single_driver_code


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
        print(f"✅ Sanitized driver code saved to: {driver_path}")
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
    :return: Driver code string or "no_valid_driver_example"
    """
    print(f"\n🔥 Extracting valid driver code only from first function in call chain...")
    matched_fuzz_driver = "no_valid_driver_example"

    if filtered_called_apis:
        # Get the first function's info from the call chain
        first_chain_func = filtered_called_apis[0]
        first_func_name = first_chain_func.get("function", "unknown_function")
        driver_paths = first_chain_func.get("matched_fuzz_drivers", [])
        print(f"  First chain function: {first_func_name}, driver paths count: {len(driver_paths)}")

        # Iterate through driver paths for this function, take first valid one
        for path in driver_paths:
            driver_code = read_single_driver_code(path, driver_lang)
            if driver_code:
                matched_fuzz_driver = driver_code
                print(f"✅ Successfully extracted driver code from first chain function (source: {path})")
                break

        if matched_fuzz_driver == "no_valid_driver_example":
            print(f"⚠️ First chain function {first_func_name} has no valid driver path")
    else:
        print(f"⚠️ No chain function info available after filtering, cannot extract driver")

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

    # 1. Extract block info for the uncovered line
    vars_for_prompt = extract_uncovered_line_info(json_input_file, line_to_extract, cli_source_file)
    if not vars_for_prompt:
        print(f"❌ No function entry containing line {line_to_extract} found in file '{cli_source_file}', exiting")
        sys.exit(1)

    if len(vars_for_prompt) > 1:
        print(f"⚠️ Warn: Found {len(vars_for_prompt)} matching blocks, will only use the first.")

    target_block = vars_for_prompt[0]
    location_function = target_block["location_function"]
    calling_functions_details = target_block.get("calling_functions_details", [])
    normal_functions_details = target_block.get("normal_functions_details", [])
    api_call_chains = target_block.get("api_call_chains", [])

    print(f"\n📋 Found {len(api_call_chains)} call chains (in order):")
    for i, c in enumerate(api_call_chains):
        print(f"  [{i}] {c}")

    # 2. Check if it's a self-API chain
    is_self_api_chain = (
        chain_index == 0 and
        len(api_call_chains) > 0 and
        "->" not in api_call_chains[0]
    )

    if is_self_api_chain:
        # Chain is the function itself
        selected_chain_str = location_function.get("function")
        selected_chain = [selected_chain_str]
        print(f"\n🔗 Detected call chain with depth 0. Target function is itself an API.")
    else:
        # Normal processing for other call chains
        if chain_index < 0 or chain_index >= len(api_call_chains):
            print(f"❌ Specified chain index {chain_index} out of range (0..{max(0, len(api_call_chains)-1)}), exiting")
            sys.exit(1)
        selected_chain_str = api_call_chains[chain_index]
        selected_chain = [s.strip() for s in selected_chain_str.split("->") if s.strip()]

    print(f"\n🔗 Selected call chain (index {chain_index}): {selected_chain_str}")
    print(f"    Parsed components: {selected_chain}")

    # 3. Strictly filter function info by chain position
    print(f"\n📋 Building function info by chain position (chain_head->calling, chain_mid->normal, chain_tail->target)...")
    filtered_called_apis = filter_called_apis_by_chain(
        selected_chain, calling_functions_details, normal_functions_details, location_function
    )
    if not filtered_called_apis:
        print("⚠️ No valid chain function info after filtering, LLM call may fail")
    else:
        print(f"✅ Built {len(filtered_called_apis)} chain function/API info entries (in chain order)")

    # 4. Extract driver example
    matched_fuzz_driver = extract_driver_from_first_chain_function(filtered_called_apis, driver_lang)

    # 5. Extract context info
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

    print(f"\n🔧 Context info prepared (composite types: {len(composite_definitions)}, type aliases: {len(typedef_definitions)}, used composites: {len(used_composites)}, used typedefs: {len(used_typedefs)})")

    # 6. Call LLM to generate fuzz driver
    print(f"\n🚀 Starting LLM call to generate {lang_display} fuzz driver...")
    client = LLMClient()
    llm_result = client.generate_driver(
        location_function, filtered_called_apis,
        composite_definitions, typedef_definitions, used_composites, used_typedefs, comprehender_info, matched_fuzz_driver,
        driver_lang,
        used_chain_index=chain_index, call_chain_str=selected_chain_str
    )

    # 7. Save generated fuzz driver
    if llm_result and "fuzz_driver_code" in llm_result:
        driver_code = llm_result["fuzz_driver_code"]
        target_func = llm_result.get("target_function", "unknown_target")
        safe_api_name = filtered_called_apis[0].get("function", "unknown_api") if filtered_called_apis else "noapi"
        safe_api_name = "".join(c if c.isalnum() or c in ('_', '-') else '_' for c in safe_api_name)

        # Use extension based on language type
        driver_filename = f"driver_{target_func}_{safe_api_name}_chain{chain_index}{file_extension}"

        with open(driver_filename, "w", encoding="utf-8") as f:
            f.write(driver_code)
        print(f"\n✅ Fuzz driver saved to: {driver_filename}")
        result_payload = {
            "status": "success",
            "driver_path": driver_filename,
            "chain_index": chain_index,
            "target_function": target_func,
            "api_function": safe_api_name,
            "language": driver_lang,
        }
        print(json.dumps(result_payload, ensure_ascii=False))
    else:
        print(f"\n❌ LLM did not return valid fuzz driver code")
        error_payload = {
            "status": "error",
            "reason": "missing_fuzz_driver_code",
            "chain_index": chain_index,
            "language": driver_lang,
        }
        print(json.dumps(error_payload, ensure_ascii=False))


def main():
    """Main entry function"""
    # Get driver language type
    driver_lang = get_driver_language()
    file_extension = get_file_extension(driver_lang)
    lang_display = get_language_display_name(driver_lang)
    print(f"🔧 Will generate {lang_display} driver file (extension: {file_extension})\n")

    # Parse command-line arguments
    if len(sys.argv) > 1 and sys.argv[1] == "--sanitize":
        # Sanitize mode
        if len(sys.argv) != 4:
            print(f"Usage (sanitize mode): python generate_harness_main.py --sanitize <driver_file_path> <compile_error_json_string>")
            sys.exit(1)
        driver_path = sys.argv[2]
        compile_error_json = sys.argv[3]
        sanitize_mode(driver_path, compile_error_json, driver_lang)
    else:
        # Generate mode
        if len(sys.argv) != 5:
            print(f"Usage: python generate_harness_main.py <target_line_number> <json_file_path> <chain_index> <source_file_path>")
            print(f"Example: python generate_harness_main.py 37 get_info_for_LLM.json 0 /path/to/ares_cancel.c")
            sys.exit(1)

        line_to_extract = sys.argv[1]
        json_input_file = sys.argv[2]
        try:
            chain_index = int(sys.argv[3])
        except ValueError:
            print("❌ Third argument must be an integer (chain index)", file=sys.stderr)
            sys.exit(1)
        cli_source_file = sys.argv[4]

        generate_mode(line_to_extract, json_input_file, chain_index, cli_source_file, driver_lang)


if __name__ == "__main__":
    main()
