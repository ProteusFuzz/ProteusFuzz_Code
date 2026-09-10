#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed generation configuration module.
Extends harness_generator configuration with seed-specific settings.
"""

import os
import sys
from pathlib import Path
from typing import Optional, Tuple


def load_toml_config(config_path: Optional[str] = None) -> dict:
    """
    Load a TOML config file.
    Priority:
    1. Provided config_path parameter
    2. CONFIG_FILE environment variable
    3. Default path ./config.toml

    :param config_path: Config file path
    :return: Config dictionary
    """
    try:
        # Python 3.11+ uses built-in tomllib
        import tomllib
        open_mode = 'rb'
    except ImportError:
        try:
            # Python 3.10 and below use tomli
            import tomli as tomllib
            open_mode = 'rb'
        except ImportError:
            # If tomli is not installed, try toml
            try:
                import toml as tomllib
                open_mode = 'r'
            except ImportError:
                print("❌ Error: tomli or toml is required to parse the config file")
                print("   Please run: pip install tomli  (Python < 3.11)")
                sys.exit(1)

    # Determine config file path
    if config_path is None:
        config_path = os.environ.get("CONFIG_FILE", "./config.toml")

    if not os.path.exists(config_path):
        print(f"❌ Config file does not exist: {config_path}")
        print("   Ensure the config file exists or set the CONFIG_FILE environment variable")
        sys.exit(1)

    try:
        with open(config_path, open_mode, encoding='utf-8' if open_mode == 'r' else None) as f:
            config = tomllib.load(f)
        print(f"✅ Successfully loaded config file: {config_path}")
        return config
    except Exception as e:
        print(f"❌ Failed to read config file {config_path}: {e}")
        sys.exit(1)


def get_seed_generation_config(config: dict) -> Tuple[str, Optional[str]]:
    """
    Extract seed generation paths from the config.

    :param config: Config dictionary
    :return: (entry_driver_path, example_seed_path)
    """
    seed_gen = config.get("seed_generation", {})

    entry_driver = seed_gen.get("entry_driver_path")
    example_seed = seed_gen.get("example_seed_path")

    if not entry_driver:
        print("❌ Missing entry_driver_path in [seed_generation] section of config file")
        sys.exit(1)

    if not example_seed:
        print("⚠️ Missing example_seed_path in [seed_generation] section of config file")
        print("   Continuing without providing an example seed to the LLM")

    return entry_driver, example_seed
