#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LLM monitor dedicated to seed generation
Based on safe_llm_monitor.py, specifically for monitoring prompts and LLM results
during seed generation
"""

import os
import sys
import json
import copy
from pathlib import Path
from datetime import datetime

def install_seed_llm_monitor():
    """Install the seed-generation LLM monitor"""
    # Check whether prompt extraction is enabled
    enable_prompt_extraction = os.environ.get('ENABLE_SEED_PROMPT_EXTRACTION', 'false').lower() == 'true'

    # Check whether LLM result extraction is enabled
    enable_result_extraction = os.environ.get('ENABLE_SEED_RESULT_EXTRACTION', 'false').lower() == 'true'

    # If neither feature is enabled, return
    if not enable_prompt_extraction and not enable_result_extraction:
        return

    # Prevent duplicate installation
    if 'requests' in sys.modules:
        import requests
        if hasattr(requests, '_seed_monitor_installed'):
            print("[Seed Monitor] Monitor already installed; skipping duplicate install")
            return

    try:
        import requests

        # Prevent duplicate installation check
        if hasattr(requests, '_seed_monitor_installed'):
            print("[Seed Monitor] Monitor already installed; skipping duplicate install")
            return

        # Preserve original method
        if not hasattr(requests, '_original_post_seed'):
            requests._original_post_seed = requests.post

        original_post = requests._original_post_seed

        def seed_monitor_post(*args, **kwargs):
            """Monitor requests.post calls for seed generation"""

            # Get URL
            url = kwargs.get('url') or (args[0] if args else None)

            # Check whether this is an LLM API call
            if url and ("chat/completions" in url or "openai" in url.lower()):
                print(f"[Seed Monitor] PID {os.getpid()}: detected seed-generation LLM call")

                # **Fully copy parameters to avoid modifying original data**
                monitor_kwargs = copy.deepcopy(kwargs) if kwargs else {}
                monitor_args = copy.deepcopy(args) if args else ()

                # Save in a non-daemon thread to ensure logs are fully written
                import threading
                threading.Thread(
                    target=_save_seed_payload_async,
                    args=(url, monitor_args, monitor_kwargs, enable_prompt_extraction, enable_result_extraction),
                    daemon=False  # Use non-daemon thread to ensure logs are fully written
                ).start()

            # **Before calling the original method, remove monitoring-related kwargs to avoid leakage**
            cleaned_kwargs = kwargs.copy()
            monitor_sentinel = cleaned_kwargs.pop('_manual_monitor_active', False)

            # **Call the original method directly with cleaned kwargs**
            response = original_post(*args, **cleaned_kwargs)

            # If result extraction is enabled, check for manual monitoring to avoid duplicates
            if enable_result_extraction and url and ("chat/completions" in url or "openai" in url.lower()):
                try:
                    # **Check thread-local manual monitor flag**
                    import threading
                    is_manually_monitored = monitor_sentinel or getattr(
                        threading.current_thread(), '_seed_manual_monitor', False
                    )

                    if not is_manually_monitored:
                        # Save in a non-daemon thread to ensure logs are fully written
                        import threading
                        threading.Thread(
                            target=_save_seed_result_async,
                            args=(url, response_data, {"trigger_source": "auto_monitor"}),
                            daemon=False  # Use non-daemon thread to ensure logs are fully written
                        ).start()
                    else:
                        print("[Seed Monitor] Skipped auto-save; handled by manual monitoring")
                except Exception as e:
                    print(f"[Seed Monitor] Failed to save LLM result: {e}")

            return response

        # Replace method and mark as installed
        requests.post = seed_monitor_post
        requests._seed_monitor_installed = True

        enabled_features = []
        if enable_prompt_extraction:
            enabled_features.append("prompt extraction")
        if enable_result_extraction:
            enabled_features.append("LLM result extraction")

        print(f"[Seed Monitor] Monitor installed (PID: {os.getpid()}) - Enabled features: {', '.join(enabled_features)}")

    except Exception as e:
        print(f"[Seed Monitor] Installation failed: {e}")


def _save_seed_payload_async(url, args, kwargs, enable_prompt_extraction, enable_result_extraction):
    """Asynchronously save seed-generation payload without affecting main flow"""
    try:
        # Only save prompt when prompt extraction is enabled
        if not enable_prompt_extraction:
            return

        # Use absolute path
        current_dir = Path.cwd()
        output_dir = current_dir / "seed_llm_prompts"
        output_dir.mkdir(exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        filename = f"seed_prompt_{timestamp}.json"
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
            "monitor_type": "seed_generation_prompt",
            "result_extraction_enabled": enable_result_extraction
        }

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)

        import sys
        print(f"[Seed Monitor] Prompt saved: {filepath.name}", flush=True)
        sys.stdout.flush()  # Force flush stdout buffer

    except Exception as e:
        print(f"[Seed Monitor] Failed to save prompt: {e}")


def classify_response_state(response_data, metadata=None):
    """Classify response state based on content and retry info"""
    # Type check to ensure metadata is a dict
    if metadata is not None and not isinstance(metadata, dict):
        metadata = {}

    retry_count = metadata.get("retry_count") if isinstance(metadata, dict) else None

    if not isinstance(response_data, dict):
        return "unknown_format"

    if "error" in response_data:
        return "api_error"

    choices = response_data.get("choices")
    if not choices:
        return "invalid_response"

    if isinstance(retry_count, int) and retry_count > 0:
        return "retry_success"

    return "normal_success"


def _save_seed_result_async(url, response_data, metadata=None):
    """Asynchronously save seed-generation LLM results (supports error responses)"""
    try:
        # Type check to ensure metadata is a dict
        if metadata is not None and not isinstance(metadata, dict):
            metadata = {}

        # Use absolute path
        current_dir = Path.cwd()
        output_dir = current_dir / "seed_llm_results"
        output_dir.mkdir(exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        filename = f"seed_result_{timestamp}.json"
        filepath = output_dir / filename

        is_dict_response = isinstance(response_data, dict)
        choices = response_data.get("choices") if is_dict_response else None

        result_payload = {
            "url": url,
            "response_data": response_data,
            "extraction_time": datetime.now().isoformat(),
            "process_id": os.getpid(),
            "working_directory": str(current_dir),
            "monitor_type": "seed_generation_result",
            "monitor_metadata": metadata or {},
            "response_type": "error" if is_dict_response and 'error' in response_data else "success"
        }

        # Enhanced content extraction logic - supports error responses
        if isinstance(choices, list) and len(choices) > 0:
            choice = choices[0]
            message = choice.get("message") if isinstance(choice, dict) else None
            content = message.get("content") if isinstance(message, dict) else None
            if content is not None:
                result_payload["generated_content"] = content
                result_payload["extraction_status"] = "success"
            else:
                result_payload["generated_content"] = None
                result_payload["extraction_status"] = "missing_content"
        elif is_dict_response and 'error' in response_data:
            result_payload["error_info"] = response_data['error']
            result_payload["generated_content"] = None
            result_payload["extraction_status"] = "error"
        else:
            result_payload["generated_content"] = None
            result_payload["extraction_status"] = "unknown_format"
            result_payload["warning"] = "Unrecognized response format"

        result_payload["response_state"] = classify_response_state(response_data, metadata)

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(result_payload, f, indent=2, ensure_ascii=False)

        # Ensure logs are shown immediately to avoid being overwritten
        status_msg = {
            "success": "LLM result saved",
            "error": "LLM error response saved",
            "unknown_format": "Unknown-format response saved",
            "missing_content": "LLM result saved (missing content)"
        }

        import sys
        log_message = f"[Seed Monitor] {status_msg.get(result_payload['extraction_status'], 'Response saved')}: {filepath.name}"
        print(log_message, flush=True)
        sys.stdout.flush()  # Force flush stdout buffer

    except Exception as e:
        print(f"[Seed Monitor] Failed to save LLM result: {e}")

# Auto-install (if env vars are set)
install_seed_llm_monitor()
