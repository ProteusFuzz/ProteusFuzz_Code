#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Configuration and Environment Management Module
Responsible for reading driver language type configuration, environment variables, etc.
"""

import os
from pathlib import Path
from typing import Literal

DriverLanguage = Literal['c', 'cpp']


def get_driver_language() -> DriverLanguage:
    """
    Get driver language type from environment variables or config file
    Priority: DRIVER_LANG env > config file > default 'c'
    :return: 'c' or 'cpp'
    """
    # Prefer reading from environment variables
    driver_lang = os.environ.get("DRIVER_LANG", "").lower()
    if driver_lang in ['c', 'cpp']:
        print(f"ℹ️ Get driver type from environment variable: {driver_lang.upper()}")
        return driver_lang

    # Attempt to read from config file
    try:
        config_path = Path(os.environ.get("CONFIG_FILE", "./config.toml"))

        if config_path.is_file():
            try:
                import tomllib
                open_mode = 'rb'
            except ImportError:
                try:
                    import tomli as tomllib
                    open_mode = 'rb'
                except ImportError:
                    import toml as tomllib
                    open_mode = 'r'

            with open(config_path, open_mode, encoding='utf-8' if open_mode == 'r' else None) as f:
                config = tomllib.load(f)

            entry_driver = config.get('seed_generation', {}).get('entry_driver_path', '')
            if entry_driver:
                ext = Path(entry_driver).suffix.lower()
                if ext in ['.cpp', '.cc', '.cxx', '.c++']:
                    print(f"ℹ️ Detected C++ driver type from config file (extension: {ext})")
                    return 'cpp'
                elif ext in ['.c']:
                    print(f"ℹ️ Detected C driver type from config file (extension: {ext})")
                    return 'c'
    except Exception as e:
        print(f"⚠️ Failed to read driver type from config file: {e}")

    # Default to C
    print("ℹ️ Using default driver type: C")
    return 'c'


def get_language_display_name(lang: DriverLanguage) -> str:
    """Get display name for language"""
    return 'C++' if lang == 'cpp' else 'C'


def get_file_extension(lang: DriverLanguage) -> str:
    """Get file extension"""
    return '.cpp' if lang == 'cpp' else '.c'


def get_token_log_path() -> str:
    """Get token log path"""
    return os.environ.get("TOKEN_LOG", "")
