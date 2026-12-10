#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LLM API Client Module
Encapsulate interaction logic with LLM API
"""

import json
import os
import time
import sys
import textwrap
import requests
from pathlib import Path
from typing import List, Dict, Optional, Any
from .config import DriverLanguage, get_language_display_name
from .token_logger import append_token_log
from .utils import extract_json_from_response

ASAN_LOG_HINTS = (
    "addresssanitizer",
    "asan runtime error",
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "heap-use-after-free",
    "stack-use-after-return",
    "global-buffer-overflow",
    "use-after-free",
)
UBSAN_LOG_HINTS = (
    "undefinedbehaviorsanitizer",
    "ubsan",
    "unsigned-integer-overflow",
    "signed-integer-overflow",
    "invalid value for type",
    "load of value",
)

class LLMClient:
    """LLM API Client"""

################# Modify this ###################
    def __init__(self,
                 api_url: str = "",
                 api_key: str = "",
                 model: str = "",
                 max_retries: int = 5):
        """
        Initialize LLM client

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

    def generate_driver(
        self,
        location_function: Dict,
        filtered_called_apis: List[Dict],
        composite_definitions: List,
        typedef_definitions: List,
        used_composites: List,
        used_typedefs: List,
        comprehender_info: str,
        matched_fuzz_driver: str,
        driver_lang: DriverLanguage = 'c',
        used_chain_index: Optional[int] = None,
        call_chain_str: Optional[str] = None
    ) -> Optional[Dict]:
        """
        Call LLM to generate fuzz driver

        :param location_function: Target function information
        :param filtered_called_apis: Filtered API list
        :param composite_definitions: Composite type definitions
        :param typedef_definitions: Type alias definitions
        :param used_composites: Used composite types
        :param used_typedefs: Used type aliases
        :param comprehender_info: API feature information
        :param matched_fuzz_driver: Matched driver example
        :param driver_lang: Driver language
        :param used_chain_index: Used call chain index
        :param call_chain_str: Call chain string
        :return: JSON result returned by LLM
        """
        return self._call_llm_api_internal(
            location_function, filtered_called_apis,
            composite_definitions, typedef_definitions,
            used_composites, used_typedefs,
            comprehender_info, matched_fuzz_driver,
            driver_lang, 0, used_chain_index, call_chain_str
        )

    def sanitize_driver(
        self,
        driver_code: str,
        compile_error: Any,
        driver_lang: DriverLanguage = 'c'
    ) -> Optional[Dict]:
        """
        Call LLM to fix driver code, can handle both compilation errors and various Sanitizer runtime crashes

        :param driver_code: Original driver code
        :param compile_error: Compilation/runtime error string or structured context dictionary
        :param driver_lang: Driver language
        :return: Fix result returned by LLM
        """
        context = self._normalize_sanitize_context(compile_error)
        return self._call_llm_sanitize_internal(driver_code, context, driver_lang, 0)

    @staticmethod
    def _trim_log_text(log_text: str, head_lines: int = 120, tail_lines: int = 120) -> str:
        """Trim log, keep head and tail fragments to avoid overly long context"""
        if not log_text:
            return ""
        lines = str(log_text).splitlines()
        if len(lines) <= head_lines + tail_lines:
            return "\n".join(lines)
        trimmed = lines[:head_lines] + ["...<log truncated>..."] + lines[-tail_lines:]
        return "\n".join(trimmed)

    @staticmethod
    def _format_seed_preview(seed: Any, max_bytes: int = 256) -> str:
        """If seed is a path, return hex digest of first max_bytes bytes"""
        if seed in (None, "", "unknown_seed"):
            return "unknown_seed (not provided)"

        seed_str = str(seed)
        seed_path = Path(seed_str)
        if not seed_path.exists():
            return f"{seed_str} (missing)"
        if not seed_path.is_file():
            return f"{seed_str} (not a regular file)"

        try:
            file_size = seed_path.stat().st_size
        except OSError as exc:
            return f"{seed_str} (stat error: {exc})"

        try:
            with seed_path.open("rb") as fp:
                data = fp.read(max_bytes)
        except OSError as exc:
            return f"{seed_str} (read error: {exc})"

        if not data:
            return f"{seed_str} (size={file_size} bytes, empty content)"

        hex_pairs = " ".join(f"{byte:02x}" for byte in data)
        wrapped_hex = textwrap.fill(hex_pairs, width=96)
        truncated = " (truncated)" if file_size > len(data) else ""
        return (
            f"{seed_str} (size={file_size} bytes)\n"
            f"Seed bytes{truncated} (first {len(data)} of {file_size} bytes, hex):\n"
            f"{wrapped_hex}"
        )

    def _normalize_sanitize_context(self, context: Any) -> Dict:
        """Normalize sanitize context to dict"""
        if isinstance(context, dict):
            normalized = context.copy()
        elif isinstance(context, str):
            normalized = {"log": context}
        else:
            normalized = {"log": str(context)}

        log_value = normalized.get("log", "")
        if isinstance(log_value, (dict, list)):
            log_value = json.dumps(log_value, ensure_ascii=False)
        trimmed_log = self._trim_log_text(str(log_value))
        normalized["log"] = trimmed_log

        ctx_type = self._infer_context_type(normalized, trimmed_log)
        normalized["type"] = ctx_type

        if ctx_type in ("asan", "ubsan"):
            normalized.setdefault("seed", "unknown_seed")
            normalized.setdefault("exit_code", "unknown")
            normalized.setdefault("stage", "runtime")
            normalized.setdefault("prompt_hint", "runtime")

        return normalized

    @staticmethod
    def _infer_context_type(meta: Dict, log_text: str) -> str:
        """Infer context type from meta and log"""
        tokens = []
        for key in ("type", "stage", "prompt_hint"):
            value = meta.get(key)
            if value:
                tokens.append(str(value).strip().lower())
        combined = " ".join(tokens)
        if "compile" in combined or "build" in combined:
            return "compile"
        if "ubsan" in combined or "undefinedbehavior" in combined:
            return "ubsan"
        if "asan" in combined or "runtime" in combined or "addresssanitizer" in combined:
            return "asan"

        log_lower = (log_text or "").lower()
        if any(keyword in log_lower for keyword in UBSAN_LOG_HINTS):
            return "ubsan"
        if any(keyword in log_lower for keyword in ASAN_LOG_HINTS):
            return "asan"
        return "compile"

    def _build_compile_sanitize_prompt(
        self,
        context: Dict,
        driver_code: str,
        code_block_lang: str,
        lang_display: str
    ) -> str:
        compile_log = context.get("log") or "(missing compiler log)"
        return f"""
You diagnose and repair C/C++ fuzz drivers so they build with clang/clang++ and link into AFL++/libFuzzer targets.

The compiler/linker log below already contains the full build context (commands, include paths, toolchain diagnostics). Use it to infer missing headers, libraries, or other requirements:
{compile_log}

Original driver source:
```{code_block_lang}
{driver_code}
```

Requirements while fixing:
1. Preserve the fuzzing entry `LLVMFuzzerTestOneInput`; never add `main`.
2. Mark all helper functions and globals as `static` (or use an anonymous namespace for C++). Do NOT mark `LLVMFuzzerTestOneInput` as static.
3. For C++ drivers, ensure `LLVMFuzzerTestOneInput` is declared with `extern "C"` if required.
4. Undefined references should be resolved by **adding header files, initializing code**, etc.—do not delete the calls to avoid the error.
5. Keep the driver AFL++-friendly: avoid long blocking operations and maintain deterministic setup.
6. Make the minimal necessary edits; retain existing logic and comments unless the fix demands change.

Task:
- Analyse the log and list each root cause of the failure before applying fixes.
- Implement the fixes while keeping the original fuzzing intent intact.
- Conclude with exactly one ```json ... ``` fenced block; do not place any other ```json fences earlier in the reply.
- The JSON object must include:
  - "fuzz_driver_code": string containing the corrected {lang_display} driver.
  - "applied_fixes": array of short strings describing each change and its rationale.
"""

    def _build_runtime_sanitize_prompt(
        self,
        context: Dict,
        driver_code: str,
        code_block_lang: str,
        lang_display: str
    ) -> str:
        seed = context.get("seed", "unknown_seed")
        seed_preview = self._format_seed_preview(seed)
        exit_code = context.get("exit_code", "unknown")
        sanitizer_trace = context.get("log") or "(missing sanitizer trace)"
        sanitizer_label = "AddressSanitizer" if context.get("type") == "asan" else "UndefinedBehaviorSanitizer"
        return f"""
You are an expert C/C++ security engineer specializing in crash triage and fuzzing.
Your task is to analyze and repair a fuzz harness that fails a {sanitizer_label} dry run.

Problem Overview:
- Trigger seed: {seed_preview}
- Exit code: {exit_code}
- {sanitizer_label} trace (trimmed):
{sanitizer_trace}

Current driver implementation:
```{code_block_lang}
{driver_code}
```

Requirements:
1. Internal Analysis (Mandatory)
  - **Identify Bug:** Read the sanitizer trace to identify the *exact* bug type (e.g., `heap-buffer-overflow`, `use-after-free`, `misaligned pointer`, `invalid shift`).
  - **Locate Source:** Map the top-most harness frame to the faulty code region and explain why the bug manifests.
  - **Correlate Seed:** Explain how the trigger seed data drives the state into the faulty condition.
2. Fix the bug while preserving the exercised API sequence—do not remove the failing calls just to avoid the crash.
3. Keep `LLVMFuzzerTestOneInput` as the entry point (no `main`). Mark helper functions/globals as `static` (or anonymous namespace for C++) and keep the harness AFL++ friendly (deterministic setup, no long blocking operations).
4. If the fix requires files, buffers, or heap objects, create and clean them deterministically so that rerunning the same seed reproduces the path.
5. Make the minimal set of edits necessary; document the root cause and fix rationale.
6. Respond with exactly one ```json ... ``` fenced block at the end containing:
   - "fuzz_driver_code": corrected {lang_display} driver source.
   - "applied_fixes": array summarizing each change and why it resolves the crash.
"""

    def _call_llm_api_internal(
        self,
        location_function, filtered_called_apis,
        composite_definitions, typedef_definitions,
        used_composites, used_typedefs, comprehender_info, matched_fuzz_driver,
        driver_lang: DriverLanguage,
        retry_count: int,
        used_chain_index: Optional[int] = None,
        call_chain_str: Optional[str] = None
    ) -> Optional[Dict]:
        """
        Internal method: Call LLM API to generate driver (with retry support)
        """
        # Adjust Prompt based on driver language type
        lang_display = get_language_display_name(driver_lang)
        code_block_lang = 'cpp' if driver_lang == 'cpp' else 'c'

        # Build Prompt
        prompt = f"""
        You are an expert in fuzz testing C/C++ code. Your task is to generate a fuzzing harness (driver)
        that can test the following uncovered code segment by properly invoking its related APIs.

        Instructions:
        1. Generate a minimal effective fuzz driver in **{lang_display}** based on the FILTERED Calling APIs and Normal Functions information, CALL CHAIN, and Uncovered function information.
        2. If the call chain is the function itself, it means the uncovered function is an API—
        directly generate a driver for it (do not invoke it indirectly via other APIs).
        3. Include necessary setup (e.g., pugixml xml_node initialization) and use LLVMFuzzerTestOneInput as entry.For C++ drivers, ensure `LLVMFuzzerTestOneInput` is declared with `extern "C"` if required.You must ensure that the program is safe for AFL++'s deferred forkserver.
        4. If the code requires a file, use "./dummy_file" and write the necessary data to it.Conduct any required cleanup afterward. Pay attention to the return value of the function and handle exceptions properly.
        5. Ensure the driver can compile as **{lang_display}** code and reach the uncovered code (no unrelated code). Pay special attention to including the required header files.
        6. Symbol visibility rules for the generated C/C++ fuzz driver:
            - Add `static` to every free function and global variable.
            (In C++, you may alternatively place such helpers in an anonymous namespace.)
            - Do NOT mark the following symbols as `static`:
            - LLVMFuzzerTestOneInput

            - Do not define `main`; the fuzzer runtime (AFL++/libFuzzer) provides it.
        7. Reference the example driver snippet (if available) for structure (do not copy):
           {matched_fuzz_driver or "No valid driver example"}
        8. **Key Contextual Information Note**: Composite type definitions (composite_definitions), type alias definitions (typedef_definitions),
           used composite types (used_composites), used typedefs (used_typedefs), and API feature information (comprehender_info) are already
           included in EACH API entry of the "FILTERED Calling APIs" below. You can extract and use these details directly from the corresponding
           API fields to ensure correct driver construction.
        9. (**CRITICAL OUTPUT CONTRACT**) Emit exactly one ```json ... ``` fenced block and place it at the very end of the reply.
           - Do not produce any earlier ```json fences or additional code fences that purport to be JSON.
           - The JSON object must contain:
             - "fuzz_driver_code": string ({lang_display} driver with headers and entry function)
             - "target_function": string (uncovered function name)
             - "used_apis": list of API names used (from FILTERED Calling APIs)
        10.  Coverage Mandate (CRITICAL):
            a.The target uncovered function "{location_function['function']}" has the following uncovered lines: {location_function['uncovered_lines']}.
            You MUST design the driver to trigger these lines.
            b. **Input strategy**: Design the LLVMFuzzerTestOneInput function to generate inputs that will likely exercise the target code paths
            c. **API invocation**: Use the FILTERED Calling APIs to create the precise conditions needed for reaching uncovered code
            d. **Error scenarios**: Include test cases that might trigger error handling or edge case paths
            e. **Boundary testing**: Consider inputs that test limits, validation, and special conditions
        11. **CRITICAL COVERAGE ANALYSIS PHASE** - Think through this step-by-step:
            a. **Analyze the uncovered lines**: {location_function['uncovered_lines']}
                - What conditions (input values, states, or sequences) are needed to reach these lines?
                - Are they inside conditional branches, error handling paths, or specific parameter validations?
                - What boundary values or special inputs might trigger these paths?
            b. **Map execution paths**: 
                - Identify the precise control flow needed to exercise each uncovered line
                - Consider both positive and negative test scenarios
                - Think about edge cases, error conditions, and unusual input combinations
            c. **Strategic input construction**:
                - Design test inputs that specifically satisfy the conditions for uncovered lines
                - Consider malformed inputs, boundary values, and edge cases
                - Plan input mutations that might trigger different code paths
        12. **COVERAGE VERIFICATION THINKING**:
            Before finalizing your driver, mentally verify:
            - Will this input likely reach 'uncovered_lines'?
            - Have I considered both normal and exceptional execution paths?
            - Are there specific input patterns that increase the probability of hitting the target lines?
            - Does the driver handle the necessary setup for these code paths?
        13.  **MANDATORY REQUIREMENTS**:
            - You MUST design the driver with the explicit goal of 'uncovered_lines'
            - Do NOT generate generic drivers - every design decision should serve the coverage objective
            - Include comprehensive boundary case handling and error condition testing
            - Ensure the driver can systematically explore different input spaces to reach target lines

        Uncovered function information:
        {json.dumps(location_function, indent=2, ensure_ascii=False)}

        CALL CHAIN (selected by index {used_chain_index}):
        {call_chain_str or "none"}

        FILTERED Calling APIs and Normal Functions information (in call chain order):
        {json.dumps(filtered_called_apis, indent=2, ensure_ascii=False)}

        Generate the {lang_display} fuzz driver.
        """

        from reason_context import load_reason_trace
        diagnosis = load_reason_trace("harness")
        if diagnosis:
            prompt += ("\nDIAGNOSTIC AGENT HANDOFF: establish the missing state using "
                       "the MDG-derived API sequence before reaching the target.\n" +
                       json.dumps({"reason_trace": diagnosis.get("reason_trace"),
                                   "missing_state": diagnosis.get("missing_state"),
                                   "call_chain": diagnosis.get("call_chain"),
                                   "evidence": diagnosis.get("evidence"),
                                   "required_apis": diagnosis.get("required_apis", []),
                                   "active_harness": diagnosis.get("active_harness", ""),
                                   "installation_rejected": diagnosis.get("installation_rejected", "")}, ensure_ascii=False))
            prompt += ("\nPRESERVE EXISTING CAPABILITIES: Extend the supplied active_harness in place. "
                       "Keep every existing API path and input interpretation reachable with the same "
                       "inputs; add the missing target path alongside them. Do not replace the old "
                       "harness with a target-only driver. The complete result must retain every "
                       "required_apis entry and every previously covered source line on the existing "
                       "corpus. Return the complete combined source. If installation_rejected is set, "
                       "correct that regression while retaining the baseline source paths.")

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": f"You are an expert in software fuzzing, code coverage, and automated test generation for {lang_display}."},
                {"role": "user", "content": prompt}
            ],
            "max_tokens": 16384,
            "temperature": 0.2
        }

        # Call API and handle retry logic
        try:
            call_type = "retry" if retry_count > 0 else "normal"
            print(f"🔡 Call LLM API to generate {lang_display} driver{'[Retry '+str(retry_count)+'/'+str(self.max_retries)+']' if retry_count > 0 else ''}...")

            response = requests.post(self.api_url, headers=self.headers, json=payload, timeout=300)

            # Try to record token
            response_is_json = response.headers.get('content-type', '').startswith('application/json')

            if response_is_json:
                try:
                    data = response.json()
                    append_token_log(
                        payload.get("model", "unknown"),
                        {"max_tokens": payload.get("max_tokens", 0)},
                        data,
                        call_type
                    )
                except:
                    pass

            # Check HTTP status code
            response.raise_for_status()

            # Handle success case
            if response_is_json:
                data = response.json()
            else:
                print(f"❌ API response is not JSON format")
                raise ValueError("Invalid response format")

            if 'choices' not in data or not data['choices']:
                error_msg = data.get('error', {}).get('message', 'unknown error')
                print(f"⚠️ API response missing 'choices' field: {error_msg}")

                # Record error but with response
                append_token_log(
                    payload.get("model", "unknown"),
                    {"max_tokens": payload.get("max_tokens", 0)},
                    data,
                    "error"
                )

                if retry_count < self.max_retries:
                    wait_time = min(30, 2 * (retry_count + 1))
                    print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                    time.sleep(wait_time)
                    return self._call_llm_api_internal(
                        location_function, filtered_called_apis,
                        composite_definitions, typedef_definitions, used_composites, used_typedefs, comprehender_info, matched_fuzz_driver,
                        driver_lang, retry_count + 1, used_chain_index, call_chain_str
                    )
                return None

            content = data['choices'][0]['message']['content']
            extracted_json = extract_json_from_response(
                content,
                required_keys=("fuzz_driver_code", "target_function", "used_apis")
            )

            if extracted_json is None:
                if retry_count < self.max_retries:
                    print(f"⚠️ JSON extraction failed, retry {retry_count + 1}/{self.max_retries}...")
                    time.sleep(2 * (retry_count + 1))
                    return self._call_llm_api_internal(
                        location_function, filtered_called_apis,
                        composite_definitions, typedef_definitions, used_composites, used_typedefs, comprehender_info, matched_fuzz_driver,
                        driver_lang, retry_count + 1, used_chain_index, call_chain_str
                    )
                else:
                    print("❌ Max retries reached (JSON extraction failed)")
                    return None

            return extracted_json

        except requests.exceptions.HTTPError as e:
            # For all HTTP errors, record one token log
            is_final_retry = (retry_count >= self.max_retries - 1)
            error_call_type = "error" if is_final_retry else "retry"

            # Check if it's 403 and contains "insufficient" keyword
            if e.response is not None and e.response.status_code == 403:
                try:
                    response_text = e.response.text
                    if "insufficient" in response_text:
                        print("FATAL_LLM_403: Forbidden by LLM API - Insufficient balance")
                        # Let upper layer auto_* catch 42, stop the entire process immediately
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

            # Print detailed error information
            error_detail = ""
            if e.response.headers.get('content-type', '').startswith('application/json'):
                try:
                    error_data = e.response.json()
                    error_detail = f"Error details: {json.dumps(error_data, ensure_ascii=False, indent=2)}"
                except:
                    error_detail = f"HTTP {e.response.status_code}: {e.response.text[:500]}"
            else:
                # HTML or other format error
                error_detail = f"HTTP {e.response.status_code}: {e.response.text[:500]}"

            print(f"⚠️ LLM API HTTP error: {str(e)}")
            print(f"   {error_detail}")

            if retry_count < self.max_retries:
                # Adjust wait time based on error type
                if e.response.status_code == 504:  # Gateway Timeout
                    wait_time = min(60, 5 * (retry_count + 1))  # 504 errors wait longer
                elif e.response.status_code == 429:  # Rate Limit
                    wait_time = min(60, 10 * (retry_count + 1))  # Rate limit waits longer
                else:
                    wait_time = min(30, 2 * (retry_count + 1))

                print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_api_internal(
                    location_function, filtered_called_apis,
                    composite_definitions, typedef_definitions, used_composites, used_typedefs, comprehender_info, matched_fuzz_driver,
                    driver_lang, retry_count + 1, used_chain_index, call_chain_str
                )
            else:
                print(f"❌ Max retries reached")
                return None

        except requests.exceptions.Timeout as e:
            # Special handling for timeout errors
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

            if retry_count < self.max_retries:
                wait_time = min(45, 3 * (retry_count + 1))
                print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_api_internal(
                    location_function, filtered_called_apis,
                    composite_definitions, typedef_definitions, used_composites, used_typedefs, comprehender_info, matched_fuzz_driver,
                    driver_lang, retry_count + 1, used_chain_index, call_chain_str
                )
            else:
                print(f"❌ Max retries reached")
                return None

        except requests.exceptions.RequestException as e:
            # Network related errors
            error_call_type = "retry" if retry_count < self.max_retries else "error"

            error_record = {
                "error": {
                    "type": "network",
                    "message": str(e),
                    "retry_count": retry_count
                },
                "usage": {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "note": "Network error - request may not have been sent"
                }
            }

            append_token_log(
                payload.get("model", "unknown"),
                {"max_tokens": payload.get("max_tokens", 0)},
                error_record,
                error_call_type
            )

            print(f"⚠️ Network request error: {str(e)}")

            if retry_count < self.max_retries:
                wait_time = min(30, 2 * (retry_count + 1))
                print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_api_internal(
                    location_function, filtered_called_apis,
                    composite_definitions, typedef_definitions, used_composites, used_typedefs, comprehender_info, matched_fuzz_driver,
                    driver_lang, retry_count + 1, used_chain_index, call_chain_str
                )
            else:
                print(f"❌ Max retries reached")
                return None

        except Exception as e:
            # Other unexpected errors
            error_call_type = "error"

            error_record = {
                "error": {
                    "type": "unexpected",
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

            if retry_count < self.max_retries:
                wait_time = min(30, 2 * (retry_count + 1))
                print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_api_internal(
                    location_function, filtered_called_apis,
                    composite_definitions, typedef_definitions, used_composites, used_typedefs, comprehender_info, matched_fuzz_driver,
                    driver_lang, retry_count + 1, used_chain_index, call_chain_str
                )
            else:
                print(f"❌ Max retries reached")
                return None

    def _call_llm_sanitize_internal(
        self,
        driver_code: str,
        context: Dict,
        driver_lang: DriverLanguage,
        retry_count: int
    ) -> Optional[Dict]:
        """Internal method: Call LLM to sanitize (fix) driver code"""
        scenario = context.get("type", "compile").lower()
        lang_display = get_language_display_name(driver_lang)
        code_block_lang = 'cpp' if driver_lang == 'cpp' else 'c'

        if scenario != "compile":
            runtime_type = "ubsan" if scenario == "ubsan" else "asan"
            context["type"] = runtime_type
            prompt = self._build_runtime_sanitize_prompt(context, driver_code, code_block_lang, lang_display)
            scenario_label = "UBSan" if runtime_type == "ubsan" else "ASan"
        else:
            prompt = self._build_compile_sanitize_prompt(context, driver_code, code_block_lang, lang_display)
            scenario_label = "Compile"

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": f"You are an expert in {lang_display} code compilation and fixing."},
                {"role": "user", "content": prompt}
            ],
            "max_tokens": 8192,
            "temperature": 0.2
        }

        try:
            retry_suffix = f"[Retry {retry_count}/{self.max_retries}]" if retry_count > 0 else ""
            print(f"🔧 Call LLM API to sanitize driver code [{scenario_label}]{retry_suffix}...")
            response = requests.post(self.api_url, headers=self.headers, json=payload, timeout=300)
            response.raise_for_status()
            data = response.json()
            append_token_log(payload.get("model", "unknown"), {"max_tokens": payload.get("max_tokens", 0)}, data, "sanitize")

            if 'choices' not in data or not data['choices']:
                error_msg = data.get('error', {}).get('message', 'unknown error')
                print(f"⚠️ API response missing 'choices' field: {error_msg}")

                append_token_log(
                    payload.get("model", "unknown"),
                    {"max_tokens": payload.get("max_tokens", 0)},
                    data,
                    "error"
                )

                if retry_count < self.max_retries:
                    wait_time = min(30, 2 * (retry_count + 1))
                    print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                    time.sleep(wait_time)
                    return self._call_llm_sanitize_internal(driver_code, context, driver_lang, retry_count + 1)
                return None

            content = data['choices'][0]['message']['content']
            extracted_json = extract_json_from_response(content)

            if extracted_json is None:
                if retry_count < self.max_retries:
                    print(f"⚠️ JSON extraction failed, retry {retry_count + 1}/{self.max_retries}...")
                    time.sleep(2 * (retry_count + 1))
                    return self._call_llm_sanitize_internal(driver_code, context, driver_lang, retry_count + 1)
                else:
                    print("❌ Max retries reached (JSON extraction failed)")
                    return None

            return extracted_json

        except requests.exceptions.HTTPError as e:
            is_final_retry = (retry_count >= self.max_retries - 1)
            error_call_type = "error" if is_final_retry else "retry"

            if e.response is not None and e.response.status_code == 403:
                try:
                    response_text = e.response.text
                    if "insufficient" in response_text:
                        print("FATAL_LLM_403: Forbidden by LLM API - Insufficient balance")
                        error_record = {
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
                            error_record,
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
                    "status_code": e.response.status_code if e.response else None,
                    "message": str(e),
                    "retry_count": retry_count,
                    "is_final": is_final_retry
                },
                "usage": {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "note": f"HTTP {e.response.status_code if e.response else 'unknown'} error in sanitize - request may not have been processed"
                }
            }

            append_token_log(
                payload.get("model", "unknown"),
                {"max_tokens": payload.get("max_tokens", 0)},
                error_record,
                error_call_type
            )

            print(f"⚠️ LLM sanitize API HTTP error: {str(e)}")

            if retry_count < self.max_retries:
                wait_time = min(30, 2 * (retry_count + 1))
                print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_sanitize_internal(driver_code, context, driver_lang, retry_count + 1)
            else:
                print(f"❌ Max retries reached")
                return None

        except requests.exceptions.Timeout as e:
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
                    "note": "Request timeout in sanitize - processing status unknown"
                }
            }

            append_token_log(
                payload.get("model", "unknown"),
                {"max_tokens": payload.get("max_tokens", 0)},
                error_record,
                error_call_type
            )

            print(f"⚠️ Sanitize request timeout: {str(e)}")

            if retry_count < self.max_retries:
                wait_time = min(45, 3 * (retry_count + 1))
                print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_sanitize_internal(driver_code, context, driver_lang, retry_count + 1)
            else:
                print(f"❌ Max retries reached")
                return None

        except requests.exceptions.RequestException as e:
            error_call_type = "retry" if retry_count < self.max_retries else "error"

            error_record = {
                "error": {
                    "type": "network",
                    "message": str(e),
                    "retry_count": retry_count
                },
                "usage": {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "note": "Network error in sanitize - request may not have been sent"
                }
            }

            append_token_log(
                payload.get("model", "unknown"),
                {"max_tokens": payload.get("max_tokens", 0)},
                error_record,
                error_call_type
            )

            print(f"⚠️ Sanitize network request error: {str(e)}")

            if retry_count < self.max_retries:
                wait_time = min(30, 2 * (retry_count + 1))
                print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_sanitize_internal(driver_code, context, driver_lang, retry_count + 1)
            else:
                print(f"❌ Max retries reached")
                return None

        except Exception as e:
            error_call_type = "error"

            error_record = {
                "error": {
                    "type": "unexpected",
                    "message": str(e),
                    "retry_count": retry_count
                },
                "usage": {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "note": "Unexpected error in sanitize"
                }
            }

            append_token_log(
                payload.get("model", "unknown"),
                {"max_tokens": payload.get("max_tokens", 0)},
                error_record,
                error_call_type
            )

            print(f"⚠️ LLM sanitize call exception: {str(e)}")

            if retry_count < self.max_retries:
                wait_time = min(30, 2 * (retry_count + 1))
                print(f"⚠️ Wait {wait_time} seconds before retry {retry_count + 1}/{self.max_retries}...")
                time.sleep(wait_time)
                return self._call_llm_sanitize_internal(driver_code, context, driver_lang, retry_count + 1)
            else:
                print(f"❌ Max retries reached")
                return None
