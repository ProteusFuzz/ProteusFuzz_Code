#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed generation main entry module
Handles command-line arguments and orchestrates seed generation workflow
"""

import sys
import os
import json
import re
import base64
import binascii
from typing import List, Dict, Optional

# Import seed generator LLM monitor (if enabled via environment variable)
try:
    from seed_llm_monitor import install_seed_llm_monitor
    install_seed_llm_monitor()
except ImportError:
    pass

# Import seed_generator module
from seed_generator.config import load_toml_config, get_seed_generation_config
from seed_generator.seed_reader import read_example_seed
from seed_generator.llm_client import SeedLLMClient
from seed_generator.kaitai import KaitaiSeedGenerator, KaitaiError
from seed_generator.entry_driver_selector import (
    parse_entry_driver,
    resolve_driver_case,
    build_selector_bytes,
)

# Common modules from harness_generator
from harness_generator.data_extractor import extract_uncovered_line_info
from harness_generator.chain_processor import filter_called_apis_by_chain
from harness_generator.driver_reader import read_single_driver_code


def _program_input_to_bytes(s: str) -> bytes:
    """
    Adaptively convert program_input to raw bytes:
      1) Prefer strict base64 decoding (most reliable)
      2) Otherwise, encode JSON-parsed string as bytes using latin-1
         (\\u00XX becomes single-byte character after json.loads, latin-1 maps 0x00..0xFF 1:1)
    """
    try:
        # First check if only contains base64 characters (ASCII)
        if all(ord(c) < 128 for c in s):
            return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        pass
    # Fallback to latin-1 encoding
    return s.encode('latin-1', 'strict')


def main():
    """Main entry function"""

    # 1. Parse command-line arguments
    if len(sys.argv) != 6:
        print(f"Usage: python {sys.argv[0]} <target_line> <json_file> <chain_index> <source_file> <block_index>")
        print(f"Example: python {sys.argv[0]} 37 get_info_for_LLM.json 0 /path/to/source.c 5")
        sys.exit(1)

    line_to_extract = sys.argv[1]
    json_input_file = sys.argv[2]

    try:
        chain_index = int(sys.argv[3])
    except ValueError:
        print("ERROR: Third argument must be an integer (chain index)", file=sys.stderr)
        sys.exit(1)

    cli_source_file = sys.argv[4]

    try:
        block_idx = int(sys.argv[5])
    except ValueError:
        print("ERROR: Fifth argument must be an integer (block index)", file=sys.stderr)
        sys.exit(1)

    # 2. Load configuration file
    print("\n[INFO] Loading configuration file...")
    config = load_toml_config()
    entry_driver_path, example_seed_path = get_seed_generation_config(config)

    # 3. Extract uncovered line info
    print(f"\n[INFO] Extracting uncovered line info...")
    vars_for_prompt = extract_uncovered_line_info(json_input_file, line_to_extract, cli_source_file)
    if not vars_for_prompt:
        print(f"ERROR: No function entry found for line {line_to_extract} in file '{cli_source_file}', exiting")
        sys.exit(1)

    if len(vars_for_prompt) > 1:
        print(f"WARNING: Found {len(vars_for_prompt)} matching blocks, will use only the first.")

    target_block = vars_for_prompt[0]
    location_function = target_block["location_function"]
    calling_functions_details = target_block.get("calling_functions_details", [])
    normal_functions_details = target_block.get("normal_functions_details", [])
    api_call_chains = target_block.get("api_call_chains", [])

    print(f"\n[INFO] Found {len(api_call_chains)} call chains (in order):")
    for i, c in enumerate(api_call_chains):
        print(f"  [{i}] {c}")

    # 4. Select call chain
    if chain_index < 0 or chain_index >= len(api_call_chains):
        print(f"ERROR: Chain index {chain_index} out of range (0..{max(0, len(api_call_chains)-1)}), exiting")
        sys.exit(1)

    selected_chain_str = api_call_chains[chain_index]
    selected_chain = [s.strip() for s in selected_chain_str.split("->") if s.strip()]
    print(f"\n[INFO] Selected chain (index {chain_index}): {selected_chain_str}")
    print(f"    Parsed components: {selected_chain}")

    # 5. Filter functions on the call chain
    print(f"\n[INFO] Building function info strictly by chain position (head->calling, middle->normal, tail->target)...")
    filtered_called_apis = filter_called_apis_by_chain(
        selected_chain, calling_functions_details, normal_functions_details, location_function
    )
    if not filtered_called_apis:
        print("WARNING: No valid chain function info after filtering, LLM call may fail")
    else:
        print(f"[OK] Built {len(filtered_called_apis)} chain function/API info entries (in chain order)")

    # 6. Parse entry driver selector info.  Adaptive cJSON uses a single
    # LLVMFuzzerTestOneInput entry, so selector bytes are not applicable.
    selector_info = None
    single_entry_driver = False
    print(f"\n[INFO] Parsing entry driver selector info...")
    try:
        selector_info = parse_entry_driver(entry_driver_path)
        print(f"[OK] Parse successful: {selector_info.describe()} (source: {entry_driver_path})")
    except Exception as e:
        try:
            entry_source = open(entry_driver_path, "r", encoding="utf-8", errors="ignore").read()
        except OSError:
            entry_source = ""
        if "LLVMFuzzerTestOneInput" in entry_source:
            single_entry_driver = True
            print(f"[OK] Single-entry harness detected; selector bytes disabled ({e})")
        else:
            print(f"ERROR: Cannot parse entry driver to generate selector bytes: {e}")
            sys.exit(1)

    # 7. Read example seed (smart text/binary)
    print(f"\n[INFO] Reading example seed...")
    example_seed_content = None
    seed_mode = 'text'  # Default text mode

    if example_seed_path:
        read_result = read_example_seed(example_seed_path)
        if read_result:
            example_seed_content, seed_mode = read_result
            print(f"[OK] Example seed read successfully, mode: {seed_mode}")
        else:
            print(f"WARNING: Could not read seed example file '{example_seed_path}', will not provide example to LLM.")
    else:
        print(f"WARNING: Config does not specify example_seed_path, will not provide example to LLM.")
    configured_seed_mode = config.get("seed_generation", {}).get("seed_mode", "auto")
    if configured_seed_mode not in ("auto", "text", "binary"):
        print(f"ERROR: Invalid seed_generation.seed_mode: {configured_seed_mode}", file=sys.stderr)
        sys.exit(1)
    if configured_seed_mode == "binary":
        seed_mode = "binary"
    elif configured_seed_mode == "text":
        seed_mode = "text"

    # 8. Collect candidate driver code (up to 5)
    print(f"\n[INFO] Collecting candidate driver code (max 5)...")
    driver_candidates: List[Dict] = []
    example_driver_name = "no_driver"

    if filtered_called_apis:
        first_chain_func = filtered_called_apis[0]
        driver_paths = list(first_chain_func.get("matched_fuzz_drivers", []))
        if not driver_paths and single_entry_driver and os.path.isfile(entry_driver_path):
            # The adaptive active_driver.c is itself the only reference driver.
            driver_paths = [entry_driver_path]
        for path in driver_paths:
            if len(driver_candidates) >= 5:
                break
            code = read_single_driver_code(path)
            if not code:
                continue
            case_index = resolve_driver_case(path, selector_info) if selector_info is not None else None
            driver_id = None
            id_match = re.search(r"LLVMFuzzerTestOneInput_(\d+)", code)
            if id_match:
                driver_id = int(id_match.group(1))
            elif case_index is not None:
                driver_id = selector_info.case_to_function_id.get(case_index)
            elif single_entry_driver:
                driver_id = 0
            else:
                fname_match = re.search(r"(\d+)", os.path.basename(path))
                if fname_match:
                    driver_id = int(fname_match.group(1))
            driver_candidates.append({
                "path": path,
                "code": code,
                "case_index": case_index,
                "driver_id": driver_id,
            })
        if driver_candidates:
            example_driver_name = os.path.basename(driver_candidates[0]["path"]).split('.')[0]
            print(f"[OK] Selected {len(driver_candidates)} drivers as candidates: {[os.path.basename(c['path']) for c in driver_candidates]}")
        else:
            print("ERROR: No reference drivers available, cannot generate selector, skipping this call.")
            skip_payload = {
                "status": "skip",
                "reason": "no_driver_candidates",
                "chain_index": chain_index,
                "block_index": block_idx
            }
            print(json.dumps(skip_payload, ensure_ascii=False), flush=True)
            sys.exit(0)

    # 9. Call LLM to generate seed
    print(f"\n[INFO] Starting LLM call to generate test seed (mode: {seed_mode})...")
    client = SeedLLMClient()
    binary_workflow = config.get("seed_generation", {}).get("binary_mode", "kaitai")
    if seed_mode == "binary" and binary_workflow == "kaitai":
        seed_config = config.get("seed_generation", {})
        if not example_seed_path or not os.path.isfile(example_seed_path):
            print("ERROR: Kaitai workflow requires an existing binary example_seed_path", file=sys.stderr)
            sys.exit(1)
        if os.path.getsize(example_seed_path) > 65536:
            print("ERROR: Binary example exceeds 64 KiB; select a smaller example", file=sys.stderr)
            sys.exit(1)
        with open(example_seed_path, "rb") as example_file:
            example_seed_content = example_file.read().hex()
        try:
            llm_result = KaitaiSeedGenerator(
                client, compiler=seed_config.get("kaitai_compiler", "auto"),
                max_refinements=int(seed_config.get("kaitai_max_refinements", 4))
            ).generate(example_seed_content, location_function, driver_candidates)
        except KaitaiError as exc:
            print(f"ERROR: Kaitai seed generation failed: {exc}", file=sys.stderr)
            sys.exit(1)
    else:
        llm_result = client.generate_seed(
            location_function, filtered_called_apis,
            driver_candidates,
            example_seed_content, seed_mode,
            used_chain_index=chain_index, call_chain_str=selected_chain_str
        )

    # 10. Save generated seed file
    if not llm_result:
        print(f"\nERROR: LLM did not return valid structured input JSON")
        sys.exit(1)

    # Generate filename
    target_func = location_function.get("function", "unknown_target")
    target_func_safe = "".join(c if c.isalnum() else '_' for c in target_func)
    seed_filename = f"block{block_idx}_{target_func_safe}_{example_driver_name}_chain{chain_index}"

    # Assemble selector + core payload.  A single-entry harness consumes the
    # raw fuzz input directly and must not receive synthetic selector bytes.
    if single_entry_driver:
        target_driver_id_int = None
        case_index = None
        selector_bytes = b""
        selector_hex = ""
    else:
        target_driver_id = llm_result.get("target_driver_id")
        try:
            target_driver_id_int = int(target_driver_id)
        except Exception:
            print(f"\nERROR: LLM did not return valid target_driver_id: {target_driver_id}")
            sys.exit(1)

        case_index = selector_info.function_id_to_case.get(target_driver_id_int)
        if case_index is None:
            print(f"\nERROR: Cannot find driver_id={target_driver_id_int} in entry driver mapping")
            sys.exit(1)

        selector_bytes = build_selector_bytes(case_index, selector_info)
        selector_hex = selector_bytes.hex()

    # Save file based on mode
    if seed_mode == 'text' and "program_input" in llm_result:
        program_input_text = llm_result["program_input"]
        core_bytes = _program_input_to_bytes(program_input_text)
        data = selector_bytes + core_bytes
        with open(seed_filename, "wb") as f:
            f.write(data)
        abs_path = os.path.abspath(seed_filename)
        print(f"\n[OK] Fuzzing SEED (text/decoded bytes) saved to: {abs_path}", flush=True)
        print(f"   Target driver: LLVMFuzzerTestOneInput_{target_driver_id_int}, case={case_index}, selector=0x{selector_hex}")
        print(f"SEED_FILE_PATH:{abs_path}", flush=True)
        result_payload = {
            "status": "success",
            "seed_path": abs_path,
            "seed_mode": seed_mode,
            "chain_index": chain_index,
            "block_index": block_idx,
            "target_driver_id": target_driver_id_int,
            "case_index": case_index,
            "selector_hex": selector_hex
        }
        print(json.dumps(result_payload, ensure_ascii=False), flush=True)

    elif seed_mode == 'binary' and ("generated_seed_hex" in llm_result or "core_bytes" in llm_result):
        seed_hex = llm_result.get("generated_seed_hex")
        try:
            core_bytes = llm_result["core_bytes"] if "core_bytes" in llm_result else bytes.fromhex(seed_hex)
            data = selector_bytes + core_bytes
            with open(seed_filename, "wb") as f:
                f.write(data)
            if "ksy" in llm_result:
                with open(seed_filename + ".ksy", "w", encoding="utf-8") as f:
                    f.write(llm_result["ksy"])
            abs_path = os.path.abspath(seed_filename)
            print(f"\n[OK] Fuzzing SEED (binary) saved to: {abs_path}", flush=True)
            print(f"   Target driver: LLVMFuzzerTestOneInput_{target_driver_id_int}, case={case_index}, selector=0x{selector_hex}")
            print(f"SEED_FILE_PATH:{abs_path}", flush=True)
            result_payload = {
                "status": "success",
                "seed_path": abs_path,
                "seed_mode": seed_mode,
                "chain_index": chain_index,
                "block_index": block_idx,
                "target_driver_id": target_driver_id_int,
                "case_index": case_index,
                "selector_hex": selector_hex
            }
            if "ksy" in llm_result:
                result_payload["ksy_path"] = os.path.abspath(seed_filename + ".ksy")
            print(json.dumps(result_payload, ensure_ascii=False), flush=True)
        except (ValueError, TypeError) as e:
            print(f"\nERROR: Invalid hex seed format from LLM: {e}")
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
        print(f"\nERROR: LLM did not return valid JSON key matching mode '{seed_mode}'.")
        print(f"   Expected key: {'program_input' if seed_mode == 'text' else 'generated_seed_hex/core_bytes'}")
        print(f"   Actual keys: {list(llm_result.keys())}")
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
