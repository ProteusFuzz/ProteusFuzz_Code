#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed Generation Configuration Module
Extends harness_generator configuration with seed-specific settings
"""

import os
import sys
from pathlib import Path
from typing import Optional, Tuple


def load_toml_config(config_path: Optional[str] = None) -> dict:
    """
    Read TOML configuration file.
    Priority:
    1. Passed config_path parameter
    2. CONFIG_FILE environment variable
    3. Default path ./config.toml

    :param config_path: Configuration file path
    :return: Configuration dictionary
    """
    try:
        # Python 3.11+ 使用内置的 tomllib
        import tomllib
        open_mode = 'rb'
    except ImportError:
        try:
            # Python 3.10 及以下使用 tomli
            import tomli as tomllib
            open_mode = 'rb'
        except ImportError:
            # 如果没有安装 tomli，尝试使用 toml
            try:
                import toml as tomllib
                open_mode = 'r'
            except ImportError:
                print("Error: Requires tomli or toml library to parse configuration file")
                print("   Please run: pip install tomli (Python < 3.11)")
                sys.exit(1)

    # 确定配置文件路径
    if config_path is None:
        config_path = os.environ.get("CONFIG_FILE", "./config.toml")

    if not os.path.exists(config_path):
        print(f"❌ Configuration file not found: {config_path}")
        print(f"   Please ensure config file exists, or specify path via CONFIG_FILE env var")
        sys.exit(1)

    try:
        with open(config_path, open_mode, encoding='utf-8' if open_mode == 'r' else None) as f:
            config = tomllib.load(f)
        print(f"✅ Successfully loaded configuration file: {config_path}")
        return config
    except Exception as e:
        print(f"❌ Failed to read configuration file {config_path}: {e}")
        sys.exit(1)


def get_seed_generation_config(config: dict) -> Tuple[str, Optional[str]]:
    """
    Extract seed generation related paths from configuration.

    :param config: Configuration dictionary
    :return: (entry_driver_path, example_seed_path)
    """
    seed_gen = config.get("seed_generation", {})

    entry_driver = seed_gen.get("entry_driver_path")
    example_seed = seed_gen.get("example_seed_path")

    if not entry_driver:
        print("❌ Missing entry_driver_path in [seed_generation] section of config")
        sys.exit(1)

    if not example_seed:
        print("⚠️ Missing example_seed_path in [seed_generation] section of config")
        print("   Will continue but won't provide example seed to LLM")

    return entry_driver, example_seed
