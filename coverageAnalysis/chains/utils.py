#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import logging
import os
from pathlib import Path

# toml support
try:
    import tomllib  # Python 3.11+
except ImportError:
    import toml as tomllib

# -------------------------- Logging (colored) --------------------------
RESET = "\033[0m"
RED = "\033[31m"
YELLOW = "\033[33m"

class ColorFormatter(logging.Formatter):
    def format(self, record):
        s = super().format(record)
        if record.levelno >= logging.ERROR:
            return f"{RED}{s}{RESET}"
        elif record.levelno >= logging.WARNING:
            return f"{YELLOW}{s}{RESET}"
        return s

# install colored formatter with minimal intrusion
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
_root = logging.getLogger()
if _root.handlers:
    for _h in _root.handlers:
        fmt = getattr(getattr(_h, 'formatter', None), '_fmt', "%(asctime)s - %(levelname)s - %(message)s")
        _h.setFormatter(ColorFormatter(fmt))
else:
    _h = logging.StreamHandler()
    _h.setLevel(logging.INFO)
    _h.setFormatter(ColorFormatter("%(asctime)s - %(levelname)s - %(message)s"))
    _root.addHandler(_h)

logger = logging.getLogger(__name__)

# -------------------------- Utilities --------------------------
def load_config(config_path="config.toml"):
    """Load configuration from TOML file"""
    with open(config_path, "rb") as f:
        return tomllib.load(f)

def load_json(file_path):
    """Load JSON data from file"""
    with open(file_path, 'r', encoding='utf-8') as f:
        return json.load(f)

def create_synthetic_usr(file_path: str, func_name: str, start_line: int) -> str:
    """Create deterministic synthetic USR for unmatchable functions"""
    file_basename = Path(file_path).name
    return f"synthetic://{file_basename}::{func_name}@L{start_line}"

def group_consecutive_lines(line_numbers):
    """Convert line numbers to range strings"""
    if not line_numbers:
        return []
    line_numbers = sorted(line_numbers)
    ranges = []
    start = prev = line_numbers[0]
    for curr in line_numbers[1:]:
        if curr != prev + 1:
            ranges.append(f"{start}-{prev}" if start != prev else str(start))
            start = curr
        prev = curr
    ranges.append(f"{start}-{prev}" if start != prev else str(start))
    return ranges

def get_default_jobs():
    """Get default number of parallel jobs based on CPU count"""
    try:
        n = os.cpu_count() or 1
        return max(1, n // 2)
    except Exception:
        return 1

def path_resolve(p):
    """Safely resolve path to absolute path"""
    if not p:
        return None
    try:
        return str(Path(p).resolve())
    except Exception:
        return p