#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Token Usage Logging Module
Record LLM API token usage
"""

import json
import time
from typing import Dict, Any
from .config import get_token_log_path


def append_token_log(model: str, payload_tokens: Dict[str, Any],
                    resp_json: Dict[str, Any], call_type: str = "normal"):
    """
    Append usage to TOKEN_LOG (JSONL).
    Record errors even if there is no actual token usage

    :param model: Model name
    :param payload_tokens: Request token configuration
    :param resp_json: API response JSON
    :param call_type: Call type (normal/retry/error/sanitize)
    """
    log_path = get_token_log_path()
    if not log_path:
        return

    try:
        # Extract usage info
        usage = resp_json.get("usage") or {}

        # If no usage but has error info, use 0 values
        if not usage and "error" in resp_json:
            usage = {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0
            }

        # OpenAI style compatibility: some have choices[0].usage or top-level usage
        if not usage and isinstance(resp_json.get("choices"), list) and resp_json["choices"]:
            usage = resp_json["choices"][0].get("usage", {}) or usage

        # Construct record
        rec = {
            "ts": int(time.time()),
            "model": model,
            "call_type": call_type,
            "usage": {
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
                "total_tokens": usage.get("total_tokens",
                                        usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0))
            }
        }

        # If there is error info, also record it
        if "error" in resp_json:
            rec["error"] = resp_json["error"]

        # If usage has a note, also preserve it
        if "note" in usage:
            rec["usage"]["note"] = usage["note"]

        # Write to log
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    except Exception as e:
        print(f"⚠️ Failed to record token usage: {e}")
