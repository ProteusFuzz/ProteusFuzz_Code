#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Driver File Reading Module
Responsible for reading and validating driver file code
"""

import os
from typing import Optional
from .config import DriverLanguage


def read_single_driver_code(driver_path: str, driver_lang: DriverLanguage = 'c') -> Optional[str]:
    """
    Read the code content of a single driver file path (handle path validity, permission issues)

    :param driver_path: Absolute/relative path of the driver file
    :param driver_lang: Driver language type ('c' or 'cpp')
    :return: Code string with markers (returns None on failure)
    """
    # 1. Check if path exists
    if not os.path.exists(driver_path):
        print(f"⚠️ Driver path does not exist: {driver_path}")
        return None

    # 2. Check if it's a file (exclude directory interference)
    if not os.path.isfile(driver_path):
        print(f"⚠️ {driver_path} is a directory, not a valid file, skipping")
        return None

    # 3. Read file content (handle permission and encoding issues)
    try:
        with open(driver_path, "r", encoding="utf-8") as f:
            code = f.read().strip()

        # Use corresponding code block markers based on language type
        lang_marker = 'cpp' if driver_lang == 'cpp' else 'c'
        return f"```{lang_marker}\n// Source: {driver_path}\n{code}\n```"

    except PermissionError:
        print(f"⚠️ No permission to read driver file: {driver_path}")
        return None
    except Exception as e:
        print(f"⚠️ Failed to read driver file {driver_path}: {str(e)}")
        return None
