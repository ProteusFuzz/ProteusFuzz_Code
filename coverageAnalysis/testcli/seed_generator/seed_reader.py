#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed file reading module.
Smart handling for text and binary seed files.
"""

import os
from typing import Optional, Tuple, Literal

SeedMode = Literal['text', 'binary']


def read_example_seed(seed_path: str) -> Optional[Tuple[str, SeedMode]]:
    """
    Read an example seed file intelligently.
    First try text mode; if that fails, fall back to binary mode:
      - binary and size <= 5000: return full hex
      - binary and size  > 5000: return head hex (2048) + separator + tail hex (2048)
    :param seed_path: Seed file path
    :return: (content string, read mode) or None
             - text mode: (text content, 'text')
             - binary mode: (hex string or head/tail sample, 'binary')
    """
    if not os.path.exists(seed_path) or not os.path.isfile(seed_path):
        print(f"⚠️ Example seed file does not exist or is not a file: {seed_path}")
        return None

    # Try text mode first
    try:
        with open(seed_path, "r", encoding="utf-8") as f:
            content = f.read()
        size_bytes = len(content.encode("utf-8", "ignore"))
        print(f"✅ Successfully read example seed in text mode: {seed_path}  (≈{size_bytes} bytes UTF-8)")
        return content, "text"

    except UnicodeDecodeError:
        print(f"⚠️ Unable to read seed in text mode; switching to binary mode: {seed_path}")
        # Binary read
        try:
            with open(seed_path, "rb") as f:
                full = f.read()
            total = len(full)

            # Thresholds and sample lengths
            THRESHOLD = 5000
            SAMPLE_HEAD = 2048
            SAMPLE_TAIL = 2048

            if total > THRESHOLD:
                head = full[:SAMPLE_HEAD]
                tail = full[-SAMPLE_TAIL:] if SAMPLE_TAIL > 0 else b""
                hex_content = (
                    head.hex()
                    + f"\n...<TRUNCATED total={total} head={len(head)} tail={len(tail)}>...\n"
                    + tail.hex()
                )
                print(f"✅ Successfully read in binary mode and returned head/tail sample: total={total}, head={len(head)}, tail={len(tail)}")
                return hex_content, "binary"
            else:
                hex_content = full.hex()
                print(f"✅ Successfully read in binary mode and converted to hex. Size {total} bytes (not truncated)")
                return hex_content, "binary"

        except Exception as e:
            print(f"⚠️ Failed to read seed file in binary mode as well {seed_path}: {e}")
            return None

    except Exception as e:
        print(f"⚠️ Unknown error while reading seed file {seed_path}: {e}")
        return None
