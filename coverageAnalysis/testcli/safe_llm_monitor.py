#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Safe, non-intrusive LLM monitor
Logs only; does not modify request behavior
"""

import os
import sys
import json
import copy
import logging
from pathlib import Path
from datetime import datetime

# Initialize logger to avoid polluting stdout
logger = logging.getLogger("safe_llm_monitor")
if not logger.handlers:
    logger.setLevel(logging.INFO)

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_formatter = logging.Formatter("[Safe Monitor] %(asctime)s - %(message)s", "%Y-%m-%d %H:%M:%S")
    stream_handler.setFormatter(stream_formatter)
    logger.addHandler(stream_handler)

    log_file_path = os.environ.get("SAFE_LLM_MONITOR_LOG_FILE")
    if log_file_path:
        file_handler = logging.FileHandler(log_file_path)
        file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(file_handler)

logger.propagate = False

def install_safe_llm_monitor():
    """Install the safe LLM monitor"""
    # Check whether prompt extraction is enabled
    enable_prompt_extraction = os.environ.get('ENABLE_HARNESS_PROMPT_EXTRACTION', 'false').lower() == 'true'

    # Check whether LLM result extraction is enabled
    enable_result_extraction = os.environ.get('ENABLE_HARNESS_RESULT_EXTRACTION', 'false').lower() == 'true'

    # Backward compatibility: enable prompt extraction if the legacy env var is set
    if os.environ.get('ENABLE_LLM_MONITORING') == 'true':
        enable_prompt_extraction = True

    # If neither feature is enabled, return
    if not enable_prompt_extraction and not enable_result_extraction:
        return

    # Prevent duplicate installation
    if 'requests' in sys.modules:
        import requests
        if hasattr(requests, '_safe_monitor_installed'):
            logger.info("Monitor already installed; skipping duplicate install")
            return

    try:
        import requests

        # Prevent duplicate installation check
        if hasattr(requests, '_safe_monitor_installed'):
            logger.info("Monitor already installed; skipping duplicate install")
            return

        # Preserve original method
        if not hasattr(requests, '_original_post_safe'):
            requests._original_post_safe = requests.post

        original_post = requests._original_post_safe

        def safe_monitor_post(*args, **kwargs):
            """Safely monitor requests.post calls - log only, no interference"""

            # Get URL
            url = kwargs.get('url') or (args[0] if args else None)

            # Check whether this is an LLM API call
            if url and ("chat/completions" in url or "openai" in url.lower()):
                logger.info("PID %s: detected LLM call", os.getpid())

                # **Fully copy parameters to avoid modifying original data**
                monitor_kwargs = copy.deepcopy(kwargs) if kwargs else {}
                monitor_args = copy.deepcopy(args) if args else ()

                # Save prompt in a background thread (if enabled)
                if enable_prompt_extraction:
                    import threading
                    threading.Thread(
                        target=_save_payload_async,
                        args=(url, monitor_args, monitor_kwargs),
                        daemon=True
                    ).start()

            # **Call the original method directly with no modifications**
            response = original_post(*args, **kwargs)

            # Save LLM result (if enabled)
            if enable_result_extraction and url and ("chat/completions" in url or "openai" in url.lower()):
                try:
                    # Try to get response data
                    if hasattr(response, 'json'):
                        response_data = response.json()
                        import threading
                        threading.Thread(
                            target=_save_result_async,
                            args=(url, response_data),
                            daemon=True
                        ).start()
                except Exception as e:
                    logger.error("Failed to save LLM result: %s", e)

            return response

        # Replace method and mark as installed
        requests.post = safe_monitor_post
        requests._safe_monitor_installed = True

        enabled_features = []
        if enable_prompt_extraction:
            enabled_features.append("prompt extraction")
        if enable_result_extraction:
            enabled_features.append("LLM result extraction")

        logger.info("Monitor installed (PID: %s) - Enabled features: %s", os.getpid(), ", ".join(enabled_features))

    except Exception as e:
        logger.error("Installation failed: %s", e)


def _save_payload_async(url, args, kwargs):
    """Asynchronously save payload without affecting main flow"""
    try:
        # Use absolute path
        current_dir = Path.cwd()
        output_dir = current_dir / "harness_llm_prompts"
        output_dir.mkdir(exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        filename = f"harness_prompt_{timestamp}.json"
        filepath = output_dir / filename

        # Extract prompt content
        messages = []
        if 'json' in kwargs:
            payload_data = kwargs['json']
            if 'messages' in payload_data:
                messages = payload_data['messages']

        payload = {
            "url": url,
            "args": args,
            "kwargs": kwargs,
            "prompt_messages": messages,
            "extraction_time": datetime.now().isoformat(),
            "process_id": os.getpid(),
            "working_directory": str(current_dir),
            "monitor_type": "harness_generation_prompt"
        }

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)

        logger.info("Prompt saved: %s", filepath.name)

    except Exception as e:
        logger.error("Failed to save prompt: %s", e)


def _save_result_async(url, response_data):
    """Asynchronously save harness-generation LLM result"""
    try:
        # Use absolute path
        current_dir = Path.cwd()
        output_dir = current_dir / "harness_llm_results"
        output_dir.mkdir(exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        filename = f"harness_result_{timestamp}.json"
        filepath = output_dir / filename

        result_payload = {
            "url": url,
            "response_data": response_data,
            "extraction_time": datetime.now().isoformat(),
            "process_id": os.getpid(),
            "working_directory": str(current_dir),
            "monitor_type": "harness_generation_result"
        }

        # Extract generated content
        if 'choices' in response_data and len(response_data['choices']) > 0:
            choice = response_data['choices'][0]
            if 'message' in choice and 'content' in choice['message']:
                result_payload["generated_content"] = choice['message']['content']

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(result_payload, f, indent=2, ensure_ascii=False)

        logger.info("LLM result saved: %s", filepath.name)

    except Exception as e:
        logger.error("Failed to save LLM result: %s", e)

# Auto-install (if env vars are set)
install_safe_llm_monitor()
