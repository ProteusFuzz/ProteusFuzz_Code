#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed Generator Package
Modular tool for generating fuzz testing input seeds
"""

from .config import (
    get_seed_generation_config,
    load_toml_config
)

from .seed_reader import (
    read_example_seed,
    SeedMode
)

from .llm_client import SeedLLMClient
from .kaitai import KaitaiSeedGenerator, KaitaiError

__version__ = "1.0.0"
__all__ = [
    # Config
    "get_seed_generation_config",
    "load_toml_config",
    # Seed Reader
    "read_example_seed",
    "SeedMode",
    # LLM Client
    "SeedLLMClient",
    "KaitaiSeedGenerator",
    "KaitaiError",
]
