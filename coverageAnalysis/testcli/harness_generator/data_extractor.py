#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Data Extraction and Validation Module
Extract function and API information corresponding to uncovered lines
"""

import json
from typing import List, Dict


def is_target_line_in_uncovered(target_line: str, uncovered_lines: List[str]) -> bool:
    """
    Check if the target line is in the uncovered lines list

    :param target_line: Target line number (string)
    :param uncovered_lines: Uncovered lines list (may include ranges like "10-20")
    :return: Whether it's in the uncovered lines
    """
    try:
        target = int(target_line)
    except ValueError:
        print(f"⚠️ Target line {target_line} is not a valid number, skipping match")
        return False

    for line_str in uncovered_lines:
        line_str = line_str.strip()
        if "-" in line_str:
            try:
                start_str, end_str = line_str.split("-", 1)
                start = int(start_str.strip())
                end = int(end_str.strip())
                if start > end:
                    start, end = end, start
                if start <= target <= end:
                    return True
            except ValueError:
                print(f"⚠️ Uncovered line {line_str} has invalid format (illegal range), skipping")
                continue
        else:
            try:
                uncovered_line = int(line_str)
                if uncovered_line == target:
                    return True
            except ValueError:
                print(f"⚠️ Uncovered line {line_str} has invalid format (illegal number), skipping")
                continue

    return False


def extract_uncovered_line_info(json_file: str, target_line: str,
                                precise_source_file: str) -> List[Dict]:
    """
    Extract function and related API information corresponding to uncovered lines

    :param json_file: JSON data file path
    :param target_line: Target line number
    :param precise_source_file: Precise source file path
    :return: List of matched block information
    """
    with open(json_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    result = []
    print(f"🔍 Starting to match JSON file (total {len(data)} blocks), target line: {target_line}, target file: '{precise_source_file}'")

    for idx, entry in enumerate(data):
        # File path matching
        if entry.get("file") != precise_source_file:
            continue

        # Uncovered line matching
        uncovered_lines = entry.get("uncovered_lines", [])
        if not is_target_line_in_uncovered(target_line, uncovered_lines):
            continue

        func_name = entry.get("function", "Unknown function name")
        print(f"✅ Matched block {idx + 1} (function name: {func_name}, file: {entry.get('file')})")

        # Extract and flatten call chains
        api_call_chains_obj = entry.get("api_call_chains", {})
        api_call_chains_flat = []
        for v in api_call_chains_obj.values():
            if isinstance(v, list):
                api_call_chains_flat.extend(v)

        result.append({
            # Directly use the entire matched entry as location_function
            "location_function": entry,
            "calling_functions_details": entry.get("calling_functions_details", []),
            "normal_functions_details": entry.get("normal_functions_details", []),
            "api_call_chains": api_call_chains_flat
        })

    print(f"🔍 Matching completed, found {len(result)} blocks containing target line and target file")
    return result
