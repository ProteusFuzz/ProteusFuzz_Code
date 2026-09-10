#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Utilities for loading uncovered prompt/reason context.

Naming rules (fixed):
- prompt_root directory: work_<block_idx+1>_<function_name>_chain<chain_idx+1>.<random>
- reason_root file: <block_idx+1>_<function_name>_chain<chain_idx+1>.json

Default when block_idx not passed uses wildcards:
- prompt match: work_*_<function_name>_chain<chain_idx+1>.*
- reason match: *_<function_name>_chain<chain_idx+1>.json
If block_idx is additionally provided, use exact block number prefix for matching.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


def _extract_function_name(token: str) -> str:
    """Extract pure function name from function call expression (remove parameter part)"""
    token = (token or "").strip()
    if not token:
        return ""
    if "(" in token:
        token = token.split("(", 1)[0]
    return token.strip()


def normalize_chain_components(chain_components: Sequence[str]) -> List[str]:
    """Normalize call chain component list, extract pure function names"""
    return [name for name in (_extract_function_name(part) for part in chain_components) if name]


def normalize_chain_from_string(chain_str: str) -> List[str]:
    """Parse from call chain string (e.g., "A -> B -> C") to normalized function name list"""
    if not chain_str:
        return []
    parts = [segment.strip() for segment in chain_str.split("->")]
    return normalize_chain_components(parts)


def _extract_driver_example(prompt_text: str) -> Optional[str]:
    """Extract Driver Example 1 code block from prompt text"""
    marker = "### Driver Example 1"
    idx = prompt_text.find(marker)
    if idx == -1:
        return None
    code_start = prompt_text.find("```", idx)
    if code_start == -1:
        return None
    code_end = prompt_text.find("```", code_start + 3)
    if code_end == -1:
        return None
    return prompt_text[code_start:code_end + 3].strip()


def _build_prompt_pattern(function_name: str, chain_index_zero_based: int, block_idx: Optional[int] = None) -> str:
    """
    Build glob match pattern for prompt directory

    Naming rule: work_<block_idx+1>_<function_name>_chain<chain_idx+1>.<random>
    When block_idx not provided, use wildcard: work_*_<function_name>_chain<chain_idx+1>.*
    """
    chain_suffix = chain_index_zero_based + 1
    block_part = block_idx + 1 if block_idx is not None else "*"
    return f"work_{block_part}_{function_name}_chain{chain_suffix}.*"


def _build_reason_pattern(function_name: str, chain_index_zero_based: int, block_idx: Optional[int] = None) -> str:
    """
    Build glob match pattern for reason JSON file

    Naming rule: <block_idx+1>_<function_name>_chain<chain_idx+1>.json
    When block_idx not provided, use wildcard: *_<function_name>_chain<chain_idx+1>.json
    """
    chain_suffix = chain_index_zero_based + 1
    block_part = block_idx + 1 if block_idx is not None else "*"
    return f"{block_part}_{function_name}_chain{chain_suffix}.json"


def _derive_reason_hint(dir_name: str) -> Optional[str]:
    """
    Derive reason file match hint from prompt directory name

    Example: work_5_foo_chain2.abc123 -> 5_foo_chain2
    """
    # Remove random code suffix
    base = dir_name.split('.', 1)[0]
    if not base:
        return None
    # Remove "work_" prefix
    if base.startswith("work_"):
        return base[5:]  # len("work_") == 5
    return base


def find_prompt_example(
    prompt_root: str,
    function_name: str,
    chain_index_zero_based: int,
    expected_chain: Optional[Sequence[str]] = None,  # Keep parameter for backward compatibility, but no longer used
    block_idx: Optional[int] = None,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Find prompt example based on fixed naming rules

    :param prompt_root: Prompt root directory path
    :param function_name: Target function name
    :param chain_index_zero_based: Call chain index (0-based)
    :param expected_chain: [Deprecated] Kept for backward compatibility, no longer used for matching
    :return: (driver_code, prompt_dir_path, reason_hint) or (None, None, None)
    """
    if not prompt_root:
        return None, None, None

    root_path = Path(prompt_root)
    if not root_path.is_dir():
        return None, None, None

    # Build exact match pattern
    pattern = _build_prompt_pattern(function_name, chain_index_zero_based, block_idx)
    candidates = sorted(root_path.rglob(pattern))

    if not candidates:
        print(f"  ℹ️ No matching prompt directory found: {pattern}")
        return None, None, None

    # Iterate through all matching directories, look for prompt.txt
    for candidate in candidates:
        if not candidate.is_dir():
            continue

        prompt_file = candidate / "prompt.txt"
        if not prompt_file.is_file():
            continue

        try:
            text = prompt_file.read_text(encoding="utf-8", errors="ignore")
        except OSError as e:
            print(f"  ⚠️ Failed to read {prompt_file}: {e}")
            continue

        # Extract Driver Example 1
        driver_block = _extract_driver_example(text)
        if not driver_block:
            print(f"  ⚠️ Driver Example 1 not found in {prompt_file}")
            continue

        # Add source comment
        block_lines = driver_block.splitlines()
        if block_lines and block_lines[0].startswith("```"):
            block_lines.insert(1, f"// Driver Example 1 extracted from {prompt_file}")
            driver_block = "\n".join(block_lines)

        # Derive reason hint
        reason_hint = _derive_reason_hint(candidate.name)

        return driver_block, str(candidate), reason_hint

    print(f"  ℹ️ Matched {len(candidates)} directories, but none have valid Driver Example 1")
    return None, None, None


def load_reason_json(
    reason_root: str,
    function_name: str,
    chain_index_zero_based: int,
    skip_dirs: Iterable[str],
    reason_hint: Optional[str] = None,
    block_idx: Optional[int] = None,
) -> Tuple[Optional[Dict], Optional[str]]:
    """
    Load reason JSON file based on fixed naming rules

    :param reason_root: Reason JSON root directory path
    :param function_name: Target function name
    :param chain_index_zero_based: Call chain index (0-based)
    :param skip_dirs: Set of directory names to skip
    :param reason_hint: Hint derived from prompt directory (e.g., "5_foo_chain2"), use with priority
    :return: (json_data, file_path) or (None, None)
    """
    if not reason_root:
        return None, None

    root_path = Path(reason_root)
    if not root_path.exists():
        return None, None

    skip_set = {sd.strip() for sd in (skip_dirs or []) if sd.strip()}

    # If there's reason_hint, prioritize exact match
    if reason_hint:
        hint_pattern = f"{reason_hint}.json"
        candidates = sorted(root_path.rglob(hint_pattern))
        result = _load_reason_from_candidates(candidates, skip_set)
        if result[0]:
            return result

    # Use standard pattern matching
    pattern = _build_reason_pattern(function_name, chain_index_zero_based, block_idx)
    candidates = sorted(root_path.rglob(pattern))

    if not candidates:
        print(f"  ℹ️ No matching reason JSON found: {pattern}")
        return None, None

    return _load_reason_from_candidates(candidates, skip_set)


def _load_reason_from_candidates(
    candidates: Sequence[Path],
    skip_set: Set[str]
) -> Tuple[Optional[Dict], Optional[str]]:
    """Load first valid reason JSON from candidate file list"""
    for candidate in candidates:
        if not candidate.is_file():
            continue
        # Check if in skip directory
        if any(skip in candidate.parts for skip in skip_set):
            continue
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"  ⚠️ Failed to read {candidate}: {e}")
            continue
        if isinstance(data, dict):
            return data, str(candidate)
    return None, None


__all__ = [
    "find_prompt_example",
    "load_reason_json",
    "normalize_chain_components",
    "normalize_chain_from_string",
]
