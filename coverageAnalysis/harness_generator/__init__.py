#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Harness Generator Package
Modular tool for generating and fixing fuzz testing drivers
"""

from .config import (
    get_driver_language,
    get_language_display_name,
    get_file_extension,
    get_token_log_path,
    DriverLanguage
)

from .llm_client import LLMClient

from .chain_processor import filter_called_apis_by_chain

from .data_extractor import (
    extract_uncovered_line_info,
    is_target_line_in_uncovered
)

from .driver_reader import read_single_driver_code

from .token_logger import append_token_log

from .utils import extract_json_from_response

__version__ = "1.0.0"
__all__ = [
    # Config
    "get_driver_language",
    "get_language_display_name",
    "get_file_extension",
    "get_token_log_path",
    "DriverLanguage",
    # LLM Client
    "LLMClient",
    # Chain Processor
    "filter_called_apis_by_chain",
    # Data Extractor
    "extract_uncovered_line_info",
    "is_target_line_in_uncovered",
    # Driver Reader
    "read_single_driver_code",
    # Token Logger
    "append_token_log",
    # Utils
    "extract_json_from_response",
]
