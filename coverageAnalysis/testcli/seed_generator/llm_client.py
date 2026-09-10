#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed generation LLM client module.
Specialized for generating fuzzing test input seeds.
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


class SeedLLMClient:
    """Seed generation LLM API client."""

################# Modify this ###################
    def __init__(self,
                 api_url: str = "",
                 api_key: str = "",
                 model: str = "",
        max_retries: int = 5):
        """
        Initialize the seed generation LLM client.

        :param api_url: API endpoint URL
        :param api_key: API key
        :param model: Model name to use
        :param max_retries: Maximum retry count
        """
        self.api_url = api_url
        self.api_key = api_key
        self.model = model
        self.max_retries = max_retries
        self.headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}"
        }

    def generate_seed(
        self,
        location_function: Dict,
        filtered_called_apis: List[Dict],
        entry_driver_code: str,
        driver_examples: List[str],  # changed to list
        example_seed_content: Optional[str],
        seed_mode: SeedMode,
        used_chain_index: Optional[int] = None,
        call_chain_str: Optional[str] = None,
        uncovered_reason: Optional[Dict] = None  # added
    ) -> Optional[Dict]:
        """
        Call the LLM to generate test seeds.

        :param location_function: Target function info
        :param filtered_called_apis: Filtered API list
        :param entry_driver_code: Entry driver code
        :param driver_examples: Driver example list
        :param example_seed_content: Example seed content
        :param seed_mode: Seed mode ('text' or 'binary')
        :param used_chain_index: Used call chain index
        :param call_chain_str: Call chain string
        :param uncovered_reason: Uncovered-reason diagnostic info
        :return: JSON result returned by the LLM
        """
        return self._call_llm_api_internal(
            location_function, filtered_called_apis,
            entry_driver_code, driver_examples,
            example_seed_content, seed_mode,
            0, used_chain_index, call_chain_str, uncovered_reason
        )

    def _build_prompt(
        self,
        location_function: Dict,
        filtered_called_apis: List[Dict],
        entry_driver_code: str,
        driver_examples: List[str],  # changed to list
        example_seed_content: Optional[str],
        seed_mode: SeedMode,
        call_chain_str: Optional[str],
        uncovered_reason: Optional[Dict] = None  # added
    ) -> str:
        """Build the seed-generation prompt."""

        # 1. Add uncovered-reason diagnostic section
        reason_section = ""
        if uncovered_reason:
            reason_json_str = json.dumps(uncovered_reason, indent=2, ensure_ascii=False)
            if len(reason_json_str) > 4000:
                reason_json_str = reason_json_str[:4000] + "\n...<reason truncated>..."

            blocker_type = uncovered_reason.get('blocker_type', 'Unknown')
            reason_summary = uncovered_reason.get('reason', 'See JSON below')
            recommendations = uncovered_reason.get('recommendations', [])

            reason_section = f"""
**DIAGNOSTIC CONTEXT (Prior Analysis - CRITICAL):**

The following diagnosis explains why the target lines remain uncovered:

```json
{reason_json_str}
```

**Key Insights to Leverage:**
- **Blocker Type**: {blocker_type}
- **Root Cause**: {reason_summary}
- **Recommendations**:
"""
            for idx, rec in enumerate(recommendations, 1):
                reason_section += f"  {idx}. {rec}\n"

            reason_section += """
**MANDATE**: Your seed design MUST directly address this diagnosis. Reference these insights when constructing your input strategy.
"""

        # 2. Modify driver example section
        driver_section = ""
        if driver_examples:
            driver_section = f"""
**Step 1.3 - Multiple Target Driver Analysis:**

We provide {len(driver_examples)} driver example(s) that invoke the target API.
Analyze ALL of them to understand different approaches:

"""
            for idx, driver_code in enumerate(driver_examples, 1):
                driver_section += f"""
**Driver Example {idx}:**
{driver_code}

"""
            driver_section += """
**CRITICAL DRIVER SELECTION**:
After analyzing the entry point routing AND these driver examples:
1. **Identify** which driver example is most suitable for reaching the uncovered lines
2. **Calculate** the exact selector byte(s) needed to route to that driver
3. **Explain** your choice in the analysis phase (this will be part of your strategy_description)
"""
        else:
            driver_section = f"""
**Step 1.3 - Target Driver Analysis:**
Analyze this test driver to understand what input it expects:
```c/cpp
{driver_examples[0] if driver_examples else "No example driver available."}
```
"""

        # Build prompt sections dynamically based on read mode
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
          You MUST output ONLY a JSON object wrapped in ```json ... ``` with exactly these keys:
          - "program_input": string (complete input including selector bytes)
          - "strategy_description": string summarizing the concrete plan executed in the seed design
          - "coverage_rationale": string explaining how/why this seed will hit the uncovered lines
          - "limitations": string describing remaining risks, assumptions, or gaps

          NO EXPLANATIONS, NO ADDITIONAL TEXT, NO MARKDOWN OUTSIDE THE JSON BLOCK.

        Example for a program that processes XML and needs a selector byte of `\\x01`:
        ```json
        {
          "program_input": "\\u0001<root><node>data</node></root>",
          "strategy_description": "Selected Driver 2 via selector byte 0x01. Crafted minimal XML with compression headers to trigger file_zmagic->uncompressbuf path.",
          "coverage_rationale": "The gzip magic bytes (0x1f 0x8b) will satisfy compr[2] check at compress.c:205, entering uncompressbuf and reaching closefd lines 925-930.",
          "limitations": "Assumes uncompressbuf is reachable; may fail if MAGIC_COMPRESS flag is not set in driver."
        }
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
          You MUST output ONLY a JSON object wrapped in ```json ... ``` with exactly these keys:
          - "generated_seed_hex": string (hexadecimal characters only, no "0x" prefixes)
          - "strategy_description": string summarizing the concrete plan executed in the seed design
          - "coverage_rationale": string explaining how/why this seed will hit the uncovered lines
          - "limitations": string describing remaining risks, assumptions, or gaps

          NO EXPLANATIONS, NO ADDITIONAL TEXT, NO MARKDOWN OUTSIDE THE JSON BLOCK.

        Example Output:
        ```json
        {
          "generated_seed_hex": "011f8b080000000000032b2c2d2cce052900d3d99e0c07000000",
          "strategy_description": "Selected Driver 1 via selector byte 0x01. Constructed gzip-compressed payload with valid header and minimal deflate stream.",
          "coverage_rationale": "Gzip signature (1f 8b) triggers compression path in file_zmagic, leading to uncompressbuf call and closefd execution at lines 925-930.",
          "limitations": "Compressed stream may require additional validation; assumes decompressor is properly initialized."
        }
        ```
        """

        prompt = f"""
You are an expert in fuzz testing, code coverage analysis, and binary/data structure design.
Your mission is to engineer a precise input that will trigger specific uncovered code lines.

{reason_section}

**PHASE 1: SYSTEMATIC CODE ANALYSIS**

**Step 1.1 - Target Coverage Analysis:**
Target Function: {location_function['function']}
Uncovered Lines: {location_function['uncovered_lines']}

CRITICAL: Analyze these uncovered lines and determine:
- What input conditions will cause execution to reach these lines?
- Are these lines in conditional branches, error handlers, or specific validation paths?
- What boundary values, special formats, or error conditions are needed?
{"- **Reference the diagnostic context above** - it contains crucial insights about why these lines are uncovered." if uncovered_reason else ""}

**Step 1.2 - Entry Point Routing Analysis:**
Carefully analyze this main dispatch logic to determine the exact routing mechanism:
```c/cpp
{entry_driver_code}
```

You MUST identify:
- Is routing based on switch-case? If so, which case value selects the target driver?
- Are multiple bytes needed for selection? What is the exact byte sequence?

{driver_section}

**PHASE 2: STRATEGIC INPUT CONSTRUCTION**

**Step 2.1 - Core Input Engineering:**
Based on your coverage analysis {"AND the diagnostic context" if uncovered_reason else ""}, design the core input that will:
- Satisfy the conditions to reach 'uncovered_lines'
- Handle any required data structures, formats, or protocols
- Include edge cases, boundary values, or special conditions as needed
{"- **Address the specific blocker identified in the diagnostic context**" if uncovered_reason else ""}

**Step 2.2 - Selector Byte Prepending:**
Based on your entry point analysis and chosen driver example, prepend the exact byte(s) that will route to the target driver.

**Step 2.3 - Final Assembly:**
Combine selector bytes + core input into the final payload.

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
        return prompt

    def _call_llm_api_internal(
        self,
        location_function, filtered_called_apis,
        entry_driver_code, driver_examples,
        example_seed_content, seed_mode,
        retry_count, used_chain_index, call_chain_str, uncovered_reason
    ) -> Optional[Dict]:
        """Internal method: call the LLM API to generate a seed (with retries)."""

        prompt = self._build_prompt(
            location_function, filtered_called_apis,
            entry_driver_code, driver_examples,
            example_seed_content, seed_mode, call_chain_str, uncovered_reason
        )

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are an expert in software fuzzing, code coverage, and automated test generation."},
                {"role": "user", "content": prompt}
            ],
            "max_tokens": 16384,
            "temperature": 0.2,
            # Mark this request as manually monitored to avoid duplicate auto-saves.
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
                # Avoid circular import - import inside the function.
                import sys
                import os
                current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                if current_dir not in sys.path:
                    sys.path.insert(0, current_dir)

                from seed_llm_monitor import _save_seed_result_async
                import threading
                meta = dict(monitor_meta)
                meta["trigger_source"] = trigger_source

                # If enhanced metadata is provided, merge it in.
                if enhanced_metadata:
                    meta.update(enhanced_metadata)

                # Save in a non-daemon thread to ensure logs are fully persisted.
                threading.Thread(
                    target=_save_seed_result_async,
                    args=(self.api_url, payload, meta),
                    daemon=False  # Non-daemon to ensure logs are fully saved.
                ).start()
            except Exception as monitor_e:
                print(f"[Seed Monitor] proactive save failed: {monitor_e}")

        data = None

        try:
            print(f"🔡 Calling LLM API to generate input{'[retry '+str(retry_count)+'/'+str(self.max_retries)+']' if retry_count > 0 else ''}...")

            # Remove the monitor marker before sending to avoid API contamination.
            api_payload = payload.copy()
            monitor_sentinel = api_payload.pop('_manual_monitor_active', False)

            # **Use thread-local storage for the monitor marker to avoid races**
            import threading
            thread_local_data = threading.current_thread()
            original_monitor_attr = getattr(thread_local_data, '_seed_manual_monitor', False)

            if monitor_sentinel:
                thread_local_data._seed_manual_monitor = True

            try:
                # Build request kwargs without the monitor marker.
                response = requests.post(self.api_url, headers=self.headers, json=api_payload, timeout=300)
            finally:
                # Restore the original thread attribute even on exceptions.
                if monitor_sentinel:
                    if original_monitor_attr:
                        thread_local_data._seed_manual_monitor = original_monitor_attr
                    else:
                        # If the attribute did not exist, remove it.
                        if hasattr(thread_local_data, '_seed_manual_monitor'):
                            delattr(thread_local_data, '_seed_manual_monitor')

            # Try to record tokens.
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

            # Check HTTP status code.
            response.raise_for_status()

            if not response_is_json:
                print("❌ API response is not JSON")
                raise ValueError("Invalid response format")

            # If the first parse failed, try once more to ensure data is fetched.
            if data is None:
                data = response.json()

            # Check whether the response is valid.
            is_valid_response = 'choices' in data and data['choices']

            if is_valid_response:
                # Valid response: save normally.
                _trigger_monitor_save(data, "manual_response")
            else:
                # Invalid response: save once with richer metadata.
                error_msg = data.get('error', {}).get('message', 'Unknown error')
                print(f"⚠️ API response missing 'choices' field: {error_msg}")

                # Record error cases with a response payload.
                append_token_log(
                    payload.get("model", "unknown"),
                    {"max_tokens": payload.get("max_tokens", 0)},
                    data,
                    "error"
                )

                # Save only once, but with enhanced metadata.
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
                        entry_driver_code, driver_examples,
                        example_seed_content, seed_mode,
                        retry_count + 1, used_chain_index, call_chain_str, uncovered_reason
                    )
                return None

            content = data['choices'][0]['message']['content']

            # Determine required keys based on seed_mode.
            if seed_mode == 'text':
                required_keys = ("program_input", "strategy_description", "coverage_rationale", "limitations")
            else:  # binary
                required_keys = ("generated_seed_hex", "strategy_description", "coverage_rationale", "limitations")

            extracted_json = extract_json_from_response(content, required_keys=required_keys)

            if extracted_json is None:
                if retry_count < self.max_retries:
                    print(f"⚠️ JSON extraction failed, retry {retry_count + 1}/{self.max_retries}...")
                    time.sleep(2 * (retry_count + 1))
                    return self._call_llm_api_internal(
                        location_function, filtered_called_apis,
                        entry_driver_code, driver_examples,
                        example_seed_content, seed_mode,
                        retry_count + 1, used_chain_index, call_chain_str, uncovered_reason
                    )
                else:
                    print("❌ Reached max retries (JSON extraction failed)")
                    return None

            return extracted_json

        except requests.exceptions.HTTPError as e:
            # HTTP error handling
            is_final_retry = (retry_count >= self.max_retries - 1)
            error_call_type = "error" if is_final_retry else "retry"

            # Check for 403 and insufficient-balance keywords.
            if e.response is not None and e.response.status_code == 403:
                try:
                    response_text = e.response.text or ""
                    response_text_lower = response_text.lower()
                    insufficient_tokens = ("insufficient", "balance", "quota", "credit")
                    if any(token in response_text_lower for token in insufficient_tokens):
                        print("FATAL_LLM_403: Forbidden by LLM API - insufficient balance")
                        # Record 403 insufficient-balance error.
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
                                "note": "HTTP 403 Forbidden - insufficient balance"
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
                    print("⚠️ 403 error; unable to parse response content")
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
                # Adjust wait time based on error type.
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
                    entry_driver_code, driver_examples,
                    example_seed_content, seed_mode,
                    retry_count + 1, used_chain_index, call_chain_str, uncovered_reason
                )
            else:
                print("❌ Reached max retries")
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

            print(f"⚠️ Request timed out: {str(e)}")
            _trigger_monitor_save(error_record, "manual_timeout")

            if retry_count < self.max_retries:
                wait_time = min(45, 3 * (retry_count + 1))
                print(f"⚠️ Waiting {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_api_internal(
                    location_function, filtered_called_apis,
                    entry_driver_code, driver_examples,
                    example_seed_content, seed_mode,
                    retry_count + 1, used_chain_index, call_chain_str, uncovered_reason
                )
            else:
                print("❌ Reached max retries")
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
                    entry_driver_code, driver_examples,
                    example_seed_content, seed_mode,
                    retry_count + 1, used_chain_index, call_chain_str, uncovered_reason
                )
            else:
                print("❌ Reached max retries")
                return None
