#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed generation main entry module
Handles command-line arguments and orchestrates seed generation workflow
"""

import sys
import os
import json
import base64
import binascii
import argparse
from typing import List, Dict, Optional

# Enable prompt and result extraction by default
os.environ.setdefault("ENABLE_SEED_PROMPT_EXTRACTION", "true")
os.environ.setdefault("ENABLE_SEED_RESULT_EXTRACTION", "true")

# Import seed generation LLM monitor (if environment variable is enabled)
try:
    from seed_llm_monitor import install_seed_llm_monitor
    install_seed_llm_monitor()
except ImportError:
    pass

# Import seed_generator modules
from seed_generator.config import load_toml_config, get_seed_generation_config
from seed_generator.seed_reader import read_example_seed
from seed_generator.llm_client import SeedLLMClient

# Common modules from harness_generator
from harness_generator.data_extractor import extract_uncovered_line_info
from harness_generator.chain_processor import filter_called_apis_by_chain
from harness_generator.driver_reader import read_single_driver_code


def _program_input_to_bytes(s: str) -> bytes:
    """
    Adaptively convert program_input to raw bytes:
      1) Prioritize strict base64 decoding (most stable)
      2) Otherwise encode the JSON-parsed string as bytes using latin-1
         (\\u00XX becomes single-byte characters after json.loads, latin-1 can map 1:1 to 0x00..0xFF)
    """
    try:
        # First check if it only contains base64 characters (ASCII)
        if all(ord(c) < 128 for c in s):
            return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        pass
    # Fallback to latin-1 encoding
    return s.encode('latin-1', 'strict')


def main():
    """Main entry function"""

    # 1. Parse command-line arguments
    parser = argparse.ArgumentParser(description="Seed generation main program")
    parser.add_argument("target_line", type=str, help="Target line number")
    parser.add_argument("json_file", type=str, help="JSON data file path")
    parser.add_argument("chain_index", type=int, help="Call chain index")
    parser.add_argument("source_file", type=str, help="Source file path")
    parser.add_argument("block_idx", type=int, help="Block index")

    # New arguments
    parser.add_argument("--reason-json", type=str, default=None,
                       help="Uncovered reason diagnosis JSON (serialized string)")
    parser.add_argument("--driver-examples", type=str, default=None,
                       help="Multiple driver example list (serialized JSON array)")

    args = parser.parse_args()

    line_to_extract = args.target_line
    json_input_file = args.json_file
    chain_index = args.chain_index
    cli_source_file = args.source_file
    block_idx = args.block_idx

    # Parse additional arguments
    reason_json: Optional[Dict] = None
    driver_examples: List[str] = []

    if args.reason_json:
        try:
            reason_json = json.loads(args.reason_json)
            print(f"✅ Loaded uncovered reason diagnosis information")
        except json.JSONDecodeError as e:
            print(f"⚠️  reason_json parsing failed: {e}")

    if args.driver_examples:
        try:
            driver_examples = json.loads(args.driver_examples)
            print(f"✅ Loaded {len(driver_examples)} driver examples")
        except json.JSONDecodeError as e:
            print(f"⚠️  driver_examples parsing failed: {e}")

    # 2. Load configuration file
    print("\n📖 Loading configuration file...")
    config = load_toml_config()
    entry_driver_path, example_seed_path = get_seed_generation_config(config)

    # 3. Extract uncovered line information
    print(f"\n🔍 Extracting uncovered line information...")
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

    # 4. Select call chain
    if chain_index < 0 or chain_index >= len(api_call_chains):
        print(f"❌ Specified call chain index {chain_index} is out of range (0..{max(0, len(api_call_chains)-1)}), exiting")
        sys.exit(1)

    selected_chain_str = api_call_chains[chain_index]
    selected_chain = [s.strip() for s in selected_chain_str.split("->") if s.strip()]
    print(f"\n🔗 Selected call chain (index {chain_index}): {selected_chain_str}")
    print(f"    Parsed components: {selected_chain}")

    # 5. Filter functions on the call chain
    print(f"\n📋 Strictly building function information by call chain position (chain head→calling, chain middle→normal, chain tail→target function)...")
    filtered_called_apis = filter_called_apis_by_chain(
        selected_chain, calling_functions_details, normal_functions_details, location_function
    )
    if not filtered_called_apis:
        print("⚠️ No valid chain function information after filtering, LLM call may fail")
    else:
        print(f"✅ Built {len(filtered_called_apis)} chain function/API information entries (in chain order)")

    # 6. Read entry driver code
    print(f"\n📄 Reading entry driver code...")
    entry_driver_code = read_single_driver_code(entry_driver_path)
    if not entry_driver_code:
        print(f"❌ Critical error: Unable to read entry driver program '{entry_driver_path}', aborting.")
        sys.exit(1)
    print(f"✅ Successfully read entry driver: {entry_driver_path}")

    # 7. Read example seed (smart text/binary)
    print(f"\n🌱 Reading example seed...")
    example_seed_content = None
    seed_mode = 'text'  # Default text mode

    if example_seed_path:
        read_result = read_example_seed(example_seed_path)
        if read_result:
            example_seed_content, seed_mode = read_result
            print(f"✅ Example seed read successfully, mode: {seed_mode}")
        else:
            print(f"⚠️ Failed to read seed example file '{example_seed_path}', will not provide example to LLM.")
    else:
        print(f"⚠️ Configuration file does not specify example_seed_path, will not provide example to LLM.")

    # 8. Prepare driver example list
    print(f"\n🔥 Preparing driver examples...")
    example_driver_name = "no_driver"

    # Prioritize using passed-in driver_examples, otherwise extract from first chain function
    if not driver_examples:
        if filtered_called_apis:
            first_chain_func = filtered_called_apis[0]
            driver_paths = first_chain_func.get("matched_fuzz_drivers", [])
            for path in driver_paths:
                code = read_single_driver_code(path)
                if code:
                    driver_examples.append(code)
                    example_driver_name = os.path.basename(path).split('.')[0]
                    print(f"✅ Extracted driver example #{len(driver_examples)} (source: {path})")
                    break

    # Set driver name based on driver_examples count (fix cache detection bug)
    if driver_examples:
        if len(driver_examples) > 1:
            example_driver_name = "multi"
        elif len(driver_examples) == 1:
            # If only one driver and no name extracted from path, use "driver"
            if example_driver_name == "no_driver":
                example_driver_name = "driver"
        print(f"✅ Prepared {len(driver_examples)} driver examples in total (identifier: {example_driver_name})")
    else:
        print("⚠️ No valid driver examples found.")

    # 9. Call LLM to generate seed
    print(f"\n🚀 Starting LLM call to generate test seed (mode: {seed_mode})...")
    if reason_json:
        print(f"   - Including uncovered reason diagnosis: {reason_json.get('blocker_type', 'Unknown')}")
    if driver_examples:
        print(f"   - Including {len(driver_examples)} driver examples")

    client = SeedLLMClient()
    llm_result = client.generate_seed(
        location_function, filtered_called_apis,
        entry_driver_code, driver_examples,
        example_seed_content, seed_mode,
        used_chain_index=chain_index, call_chain_str=selected_chain_str,
        uncovered_reason=reason_json
    )

    # 10. Save generated seed file
    if not llm_result:
        print(f"\n❌ LLM did not return valid structured input JSON")
        sys.exit(1)

    # Generate filename
    target_func = location_function.get("function", "unknown_target")
    target_func_safe = "".join(c if c.isalnum() else '_' for c in target_func)
    seed_filename = f"block{block_idx}_{target_func_safe}_{example_driver_name}_chain{chain_index}"

    # Save file based on mode
    if seed_mode == 'text' and "program_input" in llm_result:
        program_input_text = llm_result["program_input"]
        data = _program_input_to_bytes(program_input_text)
        with open(seed_filename, "wb") as f:   # Write raw bytes in binary mode
            f.write(data)
        abs_path = os.path.abspath(seed_filename)
        print(f"\n✅ Fuzzing SEED (text/decoded bytes) saved to: {abs_path}", flush=True)
        print(f"SEED_FILE_PATH:{abs_path}", flush=True)  # Add explicit identifier for extraction
        result_payload = {
            "status": "success",
            "seed_path": abs_path,
            "seed_mode": seed_mode,
            "chain_index": chain_index,
            "block_index": block_idx
        }
        print(json.dumps(result_payload, ensure_ascii=False), flush=True)

    elif seed_mode == 'binary' and "generated_seed_hex" in llm_result:
        seed_hex = llm_result["generated_seed_hex"]
        try:
            seed_bytes = bytes.fromhex(seed_hex)
            with open(seed_filename, "wb") as f:
                f.write(seed_bytes)
            abs_path = os.path.abspath(seed_filename)
            print(f"\n✅ Fuzzing SEED (binary) saved to: {abs_path}", flush=True)
            print(f"SEED_FILE_PATH:{abs_path}", flush=True)  # Add explicit identifier for extraction
            result_payload = {
                "status": "success",
                "seed_path": abs_path,
                "seed_mode": seed_mode,
                "chain_index": chain_index,
                "block_index": block_idx
            }
            print(json.dumps(result_payload, ensure_ascii=False), flush=True)
        except (ValueError, TypeError) as e:
            print(f"\n❌ Invalid hexadecimal seed format returned by LLM: {e}")
            print(f"   Returned content: {seed_hex}")
            error_payload = {
                "status": "error",
                "reason": "invalid_seed_hex",
                "chain_index": chain_index,
                "block_index": block_idx
            }
            print(json.dumps(error_payload, ensure_ascii=False), flush=True)
            sys.exit(1)
    else:
        print(f"\n❌ LLM did not return valid JSON key matching read mode '{seed_mode}'.")
        print(f"   Expected key: {'program_input' if seed_mode == 'text' else 'generated_seed_hex'}")
        print(f"   Actual returned keys: {list(llm_result.keys())}")
        error_payload = {
            "status": "error",
            "reason": "missing_expected_key",
            "expected_key": 'program_input' if seed_mode == 'text' else 'generated_seed_hex',
            "chain_index": chain_index,
            "block_index": block_idx
        }
        print(json.dumps(error_payload, ensure_ascii=False), flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
