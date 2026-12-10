#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed Generation LLM Client Module
Specialized for generating fuzzing test input seeds
"""

import json
import os
import time
import sys
import requests
from typing import List, Dict, Optional
from .seed_reader import SeedMode
from harness_generator.token_logger import append_token_log
from harness_generator.utils import extract_json_from_response
from reason_context import load_reason_trace


class SeedLLMClient:
    """Seed generation LLM API client"""

################# Modify this ###################
    def __init__(self,
                 api_url: str = "",
                 api_key: str = "",
                 model: str = "",
                 max_retries: int = 5):
        """
        Initialize seed generation LLM client

        :param api_url: API endpoint URL
        :param api_key: API key
        :param model: Model name to use
        :param max_retries: Maximum retry attempts
        """
        self.api_url = api_url or os.environ.get("PROTEUS_LLM_API_URL", "")
        self.api_key = api_key or os.environ.get("PROTEUS_LLM_API_KEY", "")
        self.model = model or os.environ.get("PROTEUS_LLM_MODEL", "")
        self.max_retries = max_retries
        self.headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}"
        }

    def ask_json(self, prompt: str) -> Optional[Dict]:
        """Make a structured request for Kaitai schema/refinement/field values."""
        payload = {"model": self.model, "messages": [
            {"role": "system", "content": "Return only a valid JSON object."},
            {"role": "user", "content": prompt}],
            "max_tokens": 16384, "temperature": 0.2}
        for attempt in range(self.max_retries + 1):
            try:
                response = requests.post(self.api_url, headers=self.headers, json=payload, timeout=300)
                response.raise_for_status()
                data = response.json()
                try:
                    append_token_log(self.model, {"max_tokens": payload["max_tokens"]}, data,
                                     "retry" if attempt else "normal")
                except Exception as log_exc:
                    print(f"Kaitai token logging failed: {log_exc}", file=sys.stderr)
                result = extract_json_from_response(data["choices"][0]["message"]["content"])
                if isinstance(result, dict):
                    return result
            except (requests.RequestException, ValueError, KeyError, IndexError) as exc:
                print(f"Kaitai LLM request {attempt + 1} failed: {exc}", file=sys.stderr)
            if attempt < self.max_retries:
                time.sleep(min(30, 2 * (attempt + 1)))
        return None

    def generate_seed(
        self,
        location_function: Dict,
        filtered_called_apis: List[Dict],
        driver_candidates: List[Dict],
        example_seed_content: Optional[str],
        seed_mode: SeedMode,
        used_chain_index: Optional[int] = None,
        call_chain_str: Optional[str] = None
    ) -> Optional[Dict]:
        """
        Call LLM to generate test seed

        :param location_function: Target function information
        :param filtered_called_apis: Filtered API list
        :param driver_candidates: Candidate driver list (including code and driver_id)
        :param example_seed_content: Example seed content
        :param seed_mode: Seed mode ('text' or 'binary')
        :param used_chain_index: Used call chain index
        :param call_chain_str: Call chain string
        :return: LLM returned JSON result
        """
        return self._call_llm_api_internal(
            location_function, filtered_called_apis,
            driver_candidates,
            example_seed_content, seed_mode,
            0, used_chain_index, call_chain_str
        )

    def _build_prompt(
        self,
        location_function: Dict,
        filtered_called_apis: List[Dict],
        driver_candidates: List[Dict],
        example_seed_content: Optional[str],
        seed_mode: SeedMode,
        call_chain_str: Optional[str]
    ) -> str:
        """Build seed generation prompt"""

        # 根据读取模式动态生成 Prompt 的相关部分
        if seed_mode == 'text':
            example_section = f"""
        **STRUCTURAL REFERENCE:**
          Study this example to understand the expected input format and structure:
        ```
        {example_seed_content or "No example seed available."}
        ```
        """
            output_format_section = """
         **ABSOLUTE OUTPUT FORMAT REQUIREMENT (NON-NEGOTIABLE):**
         Represent byte sequences using \\u00XX (Unicode escapes), not \\xNN; or return base64 instead (recommended).
          You MUST output ONLY a JSON object wrapped in ```json ... ``` with exactly two keys:
          - "program_input": string (core payload ONLY, selector bytes are NOT included)
          - "target_driver_id": integer (the numeric suffix in LLVMFuzzerTestOneInput_<id> you choose)
          
          NO EXPLANATIONS, NO ADDITIONAL TEXT, NO MARKDOWN OUTSIDE THE JSON BLOCK.

        Example for a program that processes XML:
        ```json
        {{
          "program_input": "<root><node>data</node></root>",
          "target_driver_id": 42
        }}
        ```
        """
        else:  # seed_mode == 'binary'
            example_section = f"""
        **STRUCTURAL REFERENCE:**
          Study this hexadecimal example to understand the expected input structure:
        `{example_seed_content or "No example seed available."}`
        """
            output_format_section = """
        **ABSOLUTE OUTPUT FORMAT REQUIREMENT (NON-NEGOTIABLE):**
        Represent byte sequences using \\u00XX (Unicode escapes), not \\xNN; or return base64 instead (recommended).
          You MUST output ONLY a JSON object wrapped in ```json ... ``` with exactly two keys:
          - "generated_seed_hex": string (core payload in hex, no selector bytes, no "0x" prefixes)
          - "target_driver_id": integer (the numeric suffix in LLVMFuzzerTestOneInput_<id> you choose)
          
          NO EXPLANATIONS, NO ADDITIONAL TEXT, NO MARKDOWN OUTSIDE THE JSON BLOCK.

        Example Output:
        ```json
        {{
          "generated_seed_hex": "41424344",
          "target_driver_id": 123
        }}
        ```
        """
        # 组装候选 driver 片段，便于模型选择
        driver_sections = []
        for idx, drv in enumerate(driver_candidates):
            driver_id = drv.get("driver_id")
            path_name = os.path.basename(drv.get("path", "unknown"))
            code = drv.get("code", "")
            tag = f"[{idx}] LLVMFuzzerTestOneInput_{driver_id if driver_id is not None else '?'} ({path_name})"
            driver_sections.append(f"{tag}\n```c\n{code}\n```")
        drivers_block = "\n\n".join(driver_sections) if driver_sections else "(No available driver code)"

        prompt = f"""
        You are an expert in fuzz testing, code coverage analysis, and binary/data structure design.
        Your mission is to engineer a precise input that will trigger specific uncovered code lines.

        **PHASE 1: SYSTEMATIC CODE ANALYSIS**

        **Step 1.1 - Target Coverage Analysis:**
        Target Function: {location_function['function']}
        Uncovered Lines: {location_function['uncovered_lines']}

        CRITICAL: Analyze these uncovered lines and determine:
        - What input conditions will cause execution to reach these lines?
        - Are these lines in conditional branches, error handlers, or specific validation paths?
        - What boundary values, special formats, or error conditions are needed?

        **Step 1.2 - Driver Selection:**
        Review the following candidate fuzz drivers (up to 5). Choose ONE driver that is most likely to reach the target uncovered lines and remember its LLVMFuzzerTestOneInput_<id>.
        {drivers_block}

        **Step 1.3 - Target Driver Analysis:**
        For the chosen driver, analyze the expected input format/protocol, required structures, edge/boundary cases, and how to force execution into the uncovered lines.

        **PHASE 2: STRATEGIC INPUT CONSTRUCTION**

        **Step 2.1 - Core Input Engineering:**
        Based on your coverage analysis, design the core input that will:
        - Satisfy the conditions to reach 'uncovered_lines'
        - Handle any required data structures, formats, or protocols
        - Include edge cases, boundary values, or special conditions as needed

        **Step 2.2 - Selector Handling:**
        DO NOT add routing/selector bytes. The local pipeline will prepend them automatically using your provided target_driver_id.

        **Step 2.3 - Final Output:**
        Return only the core payload plus the chosen target_driver_id in the required JSON format.

        **CONTEXT FOR ANALYSIS:**
        1. **Uncovered Target Function Details**:
            {json.dumps(location_function, indent=2, ensure_ascii=False)}
        2. **Call Chain Functions (execution order)**:
            {json.dumps(filtered_called_apis, indent=2, ensure_ascii=False)}
        3. **Target Call Chain**: {call_chain_str or "Direct function call"}

        {example_section}

        **FINAL OUTPUT REQUIREMENT:**
        After completing your analysis, output the result in the specified format ONLY.
        {output_format_section}

        Execute the analysis and generate the input now.
        """
        diagnosis = load_reason_trace("seed")
        if diagnosis:
            prompt += ("\nDIAGNOSTIC AGENT HANDOFF: satisfy these observed data constraints "
                       "while preserving the input format.\n" +
                       json.dumps({"reason_trace": diagnosis.get("reason_trace"),
                                   "constraints": diagnosis.get("constraints"),
                                   "evidence": diagnosis.get("evidence")}, ensure_ascii=False))
        return prompt

    def _call_llm_api_internal(
        self,
        location_function, filtered_called_apis,
        driver_candidates,
        example_seed_content, seed_mode,
        retry_count, used_chain_index, call_chain_str
    ) -> Optional[Dict]:
        """Internal method: Call LLM API to generate seed (with retry support)"""

        prompt = self._build_prompt(
            location_function, filtered_called_apis,
            driver_candidates,
            example_seed_content, seed_mode, call_chain_str
        )

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are an expert in software fuzzing, code coverage, and automated test generation."},
                {"role": "user", "content": prompt}
            ],
            "max_tokens": 16384,
            "temperature": 0.2,
            # Add marker indicating this request will be manually monitored to avoid duplicate auto-saves
            "_manual_monitor_active": True
        }

        call_type = "retry" if retry_count > 0 else "normal"
        monitor_meta = {
            "retry_count": retry_count,
            "max_retries": self.max_retries,
            "call_type": call_type
        }

        def _trigger_monitor_save(payload, trigger_source, enhanced_metadata=None):
            if not hasattr(requests, '_seed_monitor_installed'):
                return
            try:
                # Avoid circular import - import inside function
                import sys
                import os
                current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                if current_dir not in sys.path:
                    sys.path.insert(0, current_dir)

                from seed_llm_monitor import _save_seed_result_async
                import threading
                meta = dict(monitor_meta)
                meta["trigger_source"] = trigger_source

                # If enhanced metadata provided, merge it in
                if enhanced_metadata:
                    meta.update(enhanced_metadata)

                # Save in non-daemon thread to ensure logs are fully written
                threading.Thread(
                    target=_save_seed_result_async,
                    args=(self.api_url, payload, meta),
                    daemon=False  # 改为非守护线程，确保日志能够完整保存
                ).start()
            except Exception as monitor_e:
                print(f"[Seed Monitor] Proactive save failed: {monitor_e}")

        data = None

        try:
            print(f"🔡 Calling LLM API to generate input{'[Retry '+str(retry_count)+'/'+str(self.max_retries)+']' if retry_count > 0 else ''}...")

            # Remove monitor marker from payload before sending to avoid API pollution
            api_payload = payload.copy()
            monitor_sentinel = api_payload.pop('_manual_monitor_active', False)

            # **Use thread-local storage for monitor marker to avoid race conditions**
            import threading
            thread_local_data = threading.current_thread()
            original_monitor_attr = getattr(thread_local_data, '_seed_manual_monitor', False)

            if monitor_sentinel:
                thread_local_data._seed_manual_monitor = True

            try:
                # Build request kwargs without monitor marker
                response = requests.post(self.api_url, headers=self.headers, json=api_payload, timeout=300)
            finally:
                # Ensure thread attributes are restored even if exception occurs
                if monitor_sentinel:
                    if original_monitor_attr:
                        thread_local_data._seed_manual_monitor = original_monitor_attr
                    else:
                        # If original didn't have this attribute, remove it
                        if hasattr(thread_local_data, '_seed_manual_monitor'):
                            delattr(thread_local_data, '_seed_manual_monitor')

            # Try to record token
            response_is_json = response.headers.get('content-type', '').startswith('application/json')

            if response_is_json:
                try:
                    data = response.json()
                except Exception:
                    response_is_json = False
                    data = None
                else:
                    try:
                        append_token_log(
                            payload.get("model", "unknown"),
                            {"max_tokens": payload.get("max_tokens", 0)},
                            data,
                            call_type
                        )
                    except Exception:
                        pass

            # Check HTTP status code
            response.raise_for_status()

            if not response_is_json:
                print(f"❌ API response is not JSON format")
                raise ValueError("Invalid response format")

            # If first parse fails, try again to ensure we get data
            if data is None:
                data = response.json()

            # Check if response is valid
            is_valid_response = 'choices' in data and data['choices']

            if is_valid_response:
                # Valid response: save normally
                _trigger_monitor_save(data, "manual_response")
            else:
                # Invalid response: save once but with richer metadata
                error_msg = data.get('error', {}).get('message', 'Unknown error')
                print(f"⚠️ API response missing 'choices' field: {error_msg}")

                # Record error case but with response
                append_token_log(
                    payload.get("model", "unknown"),
                    {"max_tokens": payload.get("max_tokens", 0)},
                    data,
                    "error"
                )

                # Save once but with enhanced metadata
                enhanced_meta = dict(monitor_meta)
                enhanced_meta.update({
                    "response_validation": "invalid_choices",
                    "error_message": error_msg,
                    "has_choices": 'choices' in data,
                    "choices_value": data.get('choices'),
                    "response_state": "invalid_response"
                })
                _trigger_monitor_save(data, "manual_invalid_response", enhanced_meta)

                if retry_count < self.max_retries:
                    wait_time = min(30, 2 * (retry_count + 1))
                    print(f"⚠️ Waiting {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                    time.sleep(wait_time)
                    return self._call_llm_api_internal(
                        location_function, filtered_called_apis,
                        driver_candidates,
                        example_seed_content, seed_mode,
                        retry_count + 1, used_chain_index, call_chain_str
                    )
                return None

            content = data['choices'][0]['message']['content']
            extracted_json = extract_json_from_response(content)

            if extracted_json is None:
                if retry_count < self.max_retries:
                    print(f"⚠️ JSON extraction failed, retry {retry_count + 1}/{self.max_retries}...")
                    time.sleep(2 * (retry_count + 1))
                    return self._call_llm_api_internal(
                        location_function, filtered_called_apis,
                        driver_candidates,
                        example_seed_content, seed_mode,
                        retry_count + 1, used_chain_index, call_chain_str
                    )
                else:
                    print("❌ Maximum retry limit reached (JSON extraction failed)")
                    return None

            return extracted_json

        except requests.exceptions.HTTPError as e:
            # HTTP error handling
            is_final_retry = (retry_count >= self.max_retries - 1)
            error_call_type = "error" if is_final_retry else "retry"

            # Check if it's 403 and contains "insufficient" keyword
            if e.response is not None and e.response.status_code == 403:
                try:
                    response_text = e.response.text
                    if "不足" in response_text:
                        print("FATAL_LLM_403: Forbidden by LLM API - Insufficient balance")
                        # Record 403 insufficient balance error
                        error_record_403 = {
                            "error": {
                                "status_code": 403,
                                "message": "Insufficient balance",
                                "retry_count": retry_count,
                                "is_final": True
                            },
                            "usage": {
                                "prompt_tokens": 0,
                                "completion_tokens": 0,
                                "total_tokens": 0,
                                "note": "HTTP 403 Forbidden - Insufficient balance"
                            }
                        }
                        append_token_log(
                            payload.get("model", "unknown"),
                            {"max_tokens": payload.get("max_tokens", 0)},
                            error_record_403,
                            "error"
                        )
                        sys.exit(42)
                    else:
                        print(f"⚠️ 403 error but not insufficient balance: {response_text[:200]}")
                except Exception:
                    print("⚠️ 403 error, cannot parse response content")
                    pass

            error_record = {
                "error": {
                    "status_code": e.response.status_code,
                    "message": str(e),
                    "retry_count": retry_count,
                    "is_final": is_final_retry
                },
                "usage": {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "note": f"HTTP {e.response.status_code} error - request may not have been processed"
                }
            }

            append_token_log(
                payload.get("model", "unknown"),
                {"max_tokens": payload.get("max_tokens", 0)},
                error_record,
                error_call_type
            )

            if data is not None:
                _trigger_monitor_save(data, "manual_http_error")
            else:
                _trigger_monitor_save(error_record, "manual_http_error")

            print(f"⚠️ LLM API HTTP error: {str(e)}")

            if retry_count < self.max_retries:
                # Adjust wait time based on error type
                if e.response.status_code == 504:
                    wait_time = min(60, 5 * (retry_count + 1))
                elif e.response.status_code == 429:
                    wait_time = min(60, 10 * (retry_count + 1))
                else:
                    wait_time = min(30, 2 * (retry_count + 1))

                print(f"⚠️ Waiting {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_api_internal(
                    location_function, filtered_called_apis,
                    driver_candidates,
                    example_seed_content, seed_mode,
                    retry_count + 1, used_chain_index, call_chain_str
                )
            else:
                print(f"❌ Maximum retry limit reached")
                return None

        except requests.exceptions.Timeout as e:
            # Timeout error handling
            error_call_type = "retry" if retry_count < self.max_retries else "error"

            error_record = {
                "error": {
                    "type": "timeout",
                    "message": str(e),
                    "retry_count": retry_count
                },
                "usage": {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "note": "Request timeout - processing status unknown"
                }
            }

            append_token_log(
                payload.get("model", "unknown"),
                {"max_tokens": payload.get("max_tokens", 0)},
                error_record,
                error_call_type
            )

            print(f"⚠️ Request timeout: {str(e)}")
            _trigger_monitor_save(error_record, "manual_timeout")

            if retry_count < self.max_retries:
                wait_time = min(45, 3 * (retry_count + 1))
                print(f"⚠️ Waiting {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_api_internal(
                    location_function, filtered_called_apis,
                    driver_candidates,
                    example_seed_content, seed_mode,
                    retry_count + 1, used_chain_index, call_chain_str
                )
            else:
                print(f"❌ Maximum retry limit reached")
                return None

        except Exception as e:
            # Other error handling
            error_call_type = "error"

            error_record = {
                "error": {
                    "type": type(e).__name__,
                    "message": str(e),
                    "retry_count": retry_count
                },
                "usage": {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "note": "Unexpected error"
                }
            }

            append_token_log(
                payload.get("model", "unknown"),
                {"max_tokens": payload.get("max_tokens", 0)},
                error_record,
                error_call_type
            )

            print(f"⚠️ LLM API call exception: {str(e)}")
            _trigger_monitor_save(error_record, "manual_exception")

            if retry_count < self.max_retries:
                wait_time = min(30, 2 * (retry_count + 1))
                print(f"⚠️ Waiting {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_api_internal(
                    location_function, filtered_called_apis,
                    driver_candidates,
                    example_seed_content, seed_mode,
                    retry_count + 1, used_chain_index, call_chain_str
                )
            else:
                print(f"❌ Maximum retry limit reached")
                return None
