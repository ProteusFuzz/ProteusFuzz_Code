#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Parse selector bytes and case mapping from entry driver.
Enable local pipeline to generate selector bytes without LLM.
"""
from __future__ import annotations

import os
import re
from functools import lru_cache
from typing import Dict, Optional


class EntryDriverSelectorInfo:
    """Structured description of entry driver selection information."""

    def __init__(
        self,
        selector_byte_length: int,
        modulus: int,
        case_to_function_id: Dict[int, int],
        function_id_to_case: Dict[int, int],
    ) -> None:
        self.selector_byte_length = selector_byte_length
        self.modulus = modulus
        self.case_to_function_id = case_to_function_id
        self.function_id_to_case = function_id_to_case

    def describe(self) -> str:
        return (
            f"selector_len={self.selector_byte_length}, modulus={self.modulus}, "
            f"mapped_cases={len(self.case_to_function_id)}"
        )


@lru_cache(maxsize=2)
def parse_entry_driver(entry_driver_path: str) -> EntryDriverSelectorInfo:
    """
    Parse selector reading method and switch-case mapping from entry.c.

    Expected pattern:
        memcpy(&driverIndex, selector, <len>);
        switch (driverIndex % <mod>) { case X: return LLVMFuzzerTestOneInput_Y(...);
    """
    if not os.path.isfile(entry_driver_path):
        raise FileNotFoundError(f"Entry driver not found: {entry_driver_path}")

    with open(entry_driver_path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    memcpy_match = re.search(r"memcpy\s*\(\s*&\s*driverIndex\s*,\s*selector\s*,\s*(\d+)\s*\)", content)
    if not memcpy_match:
        raise ValueError("Could not find selector memcpy statement in entry driver")
    selector_len = int(memcpy_match.group(1))

    switch_match = re.search(r"switch\s*\(\s*driverIndex\s*%\s*(\d+)\s*\)", content)
    if not switch_match:
        raise ValueError("Could not find switch(driverIndex % N) statement in entry driver")
    modulus = int(switch_match.group(1))

    case_pairs = re.findall(
        r"case\s+(\d+)\s*:\s*return\s+LLVMFuzzerTestOneInput_(\d+)\s*\(", content
    )
    if not case_pairs:
        raise ValueError("Could not parse case -> LLVMFuzzerTestOneInput_X mapping from entry driver")

    case_to_function_id = {int(case): int(func_id) for case, func_id in case_pairs}
    function_id_to_case = {func_id: case for case, func_id in case_to_function_id.items()}

    return EntryDriverSelectorInfo(selector_len, modulus, case_to_function_id, function_id_to_case)


def resolve_driver_case(driver_path: str, selector_info: EntryDriverSelectorInfo) -> Optional[int]:
    """Given driver source file path, parse function ID and map to case index."""
    driver_id = _extract_driver_id(driver_path)
    if driver_id is None:
        return None
    return selector_info.function_id_to_case.get(driver_id)


def _extract_driver_id(driver_path: str) -> Optional[int]:
    """Extract numeric part of LLVMFuzzerTestOneInput_<id> from driver source or filename."""
    try:
        with open(driver_path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except OSError:
        text = ""

    match = re.search(r"LLVMFuzzerTestOneInput_(\d+)", text)
    if match:
        return int(match.group(1))

    basename = os.path.basename(driver_path)
    num_match = re.search(r"(\d+)", basename)
    if num_match:
        return int(num_match.group(1))
    return None


def build_selector_bytes(case_index: int, selector_info: EntryDriverSelectorInfo) -> bytes:
    """Generate selector bytes from case index (default assumes little-endian)."""
    if case_index < 0:
        raise ValueError("case_index cannot be negative")
    return case_index.to_bytes(selector_info.selector_byte_length, byteorder="little", signed=False)
