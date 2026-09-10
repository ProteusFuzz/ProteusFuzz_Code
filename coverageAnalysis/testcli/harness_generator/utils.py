#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
General utility functions module
Provides JSON parsing and other common functionality
"""

import json
from typing import Optional, Dict, Any, Iterable


def extract_json_from_response(
    content: str,
    required_keys: Optional[Iterable[str]] = None
) -> Optional[Dict[str, Any]]:
    """
    Extract JSON from LLM response (parse from ```json ... ``` blocks)

    :param content: LLM response content
    :return: Parsed JSON dictionary, or None on failure
    """
    json_blocks = []
    lower_content = content.lower()
    search_pos = 0
    fence_token = "```json"

    while True:
        start = lower_content.find(fence_token, search_pos)
        if start == -1:
            break
        block_start = start + len(fence_token)
        end = content.find("```", block_start)
        if end == -1:
            break
        json_blocks.append(content[block_start:end])
        search_pos = end + 3

    for block in reversed(json_blocks):
        json_str = block.strip()
        if not json_str:
            continue
        try:
            parsed = json.loads(json_str)
        except json.JSONDecodeError:
            continue
        if required_keys and not all(key in parsed for key in required_keys):
            continue
        return parsed

    try:
        parsed = json.loads(content)  # Try to parse non-code-block content directly
    except json.JSONDecodeError:
        pass
    else:
        if not required_keys or all(key in parsed for key in required_keys):
            return parsed

    # Fallback: use brace pairing to extract possible JSON substrings, compatible with unfenced replies
    candidates = []
    brace_depth = 0
    start_idx = None
    in_string = False
    escape = False

    for idx, ch in enumerate(content):
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
            continue

        if ch == '{':
            if brace_depth == 0:
                start_idx = idx
            brace_depth += 1
        elif ch == '}':
            if brace_depth > 0:
                brace_depth -= 1
                if brace_depth == 0 and start_idx is not None:
                    candidates.append(content[start_idx:idx + 1])
                    start_idx = None

    for candidate in reversed(candidates):
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if required_keys and not all(key in parsed for key in required_keys):
            continue
        return parsed

    return None
