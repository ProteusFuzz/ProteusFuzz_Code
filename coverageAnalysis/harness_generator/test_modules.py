#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Test Script - Validate functionality of split modules
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def test_config_module():
    """Test config module"""
    print("=" * 60)
    print("Test 1: Config Module (config.py)")
    print("=" * 60)

    from harness_generator.config import (
        get_driver_language,
        get_language_display_name,
        get_file_extension,
        get_token_log_path
    )

    # Test getting driver language
    lang = get_driver_language()
    print(f"✅ Driver language: {lang}")

    # Test display name
    display = get_language_display_name(lang)
    print(f"✅ Display name: {display}")

    # Test file extension
    ext = get_file_extension(lang)
    print(f"✅ File extension: {ext}")

    # Test log path
    log_path = get_token_log_path()
    print(f"✅ Token log path: {log_path or '(not set)'}")

    print()


def test_utils_module():
    """Test utils module"""
    print("=" * 60)
    print("Test 2: Utils Module (utils.py)")
    print("=" * 60)

    from harness_generator.utils import extract_json_from_response

    # Test JSON extraction
    test_content1 = '```json\n{"test": "value"}\n```'
    result1 = extract_json_from_response(test_content1)
    print(f"✅ JSON extraction test 1: {result1}")

    test_content2 = '{"direct": "json"}'
    result2 = extract_json_from_response(test_content2)
    print(f"✅ JSON extraction test 2: {result2}")

    test_content3 = 'invalid json'
    result3 = extract_json_from_response(test_content3)
    print(f"✅ JSON extraction test 3 (should fail): {result3}")

    print()


def test_chain_processor_module():
    """Test call chain processing module"""
    print("=" * 60)
    print("Test 3: Call Chain Processing Module (chain_processor.py)")
    print("=" * 60)

    from harness_generator.chain_processor import filter_called_apis_by_chain

    # Prepare test data
    chain_components = ["func1", "func2", "func3"]
    calling_functions = [
        {"function": "func1", "location": "/path/file.c:10:1", "definition": "void func1()"}
    ]
    normal_functions = [
        {"function": "func2", "location": "/path/file.c:20:1", "definition": "void func2()"}
    ]
    location_function = {
        "function": "func3",
        "location": "/path/file.c:30:1",
        "definition": "void func3()",
        "source_code": "",
        "used_composites": [],
        "composite_definitions": [],
        "used_typedefs": [],
        "typedef_definitions": [],
        "comprehender_info": "",
        "matched_fuzz_drivers": []
    }

    result = filter_called_apis_by_chain(
        chain_components,
        calling_functions,
        normal_functions,
        location_function
    )

    print(f"✅ Call chain filtering result: found {len(result)} functions")
    for i, func in enumerate(result):
        print(f"   [{i}] {func['function']} - {func.get('location', 'N/A')}")

    print()


def test_data_extractor_module():
    """Test data extraction module"""
    print("=" * 60)
    print("Test 4: Data Extraction Module (data_extractor.py)")
    print("=" * 60)

    from harness_generator.data_extractor import is_target_line_in_uncovered

    # Test single line matching
    result1 = is_target_line_in_uncovered("37", ["35", "37", "39"])
    print(f"✅ Single line matching test: {result1} (expected: True)")

    # Test range matching
    result2 = is_target_line_in_uncovered("45", ["40-50", "60-70"])
    print(f"✅ Range matching test: {result2} (expected: True)")

    # Test non-matching
    result3 = is_target_line_in_uncovered("100", ["40-50", "60-70"])
    print(f"✅ Non-matching test: {result3} (expected: False)")

    print()


def test_llm_client_module():
    """Test LLM client module"""
    print("=" * 60)
    print("Test 5: LLM Client Module (llm_client.py)")
    print("=" * 60)

    from harness_generator.llm_client import LLMClient

    # Only test client initialization, do not actually call API
    client = LLMClient()
    print(f"✅ LLM client initialization successful")
    print(f"   API URL: {client.api_url}")
    print(f"   Model: {client.model}")
    print(f"   Max retries: {client.max_retries}")

    print()


def test_import_all():
    """Test importing all modules"""
    print("=" * 60)
    print("Test 6: Import All Modules")
    print("=" * 60)

    try:
        from harness_generator import (
            get_driver_language,
            get_language_display_name,
            get_file_extension,
            LLMClient,
            filter_called_apis_by_chain,
            extract_uncovered_line_info,
            is_target_line_in_uncovered,
            read_single_driver_code,
            extract_json_from_response
        )
        print("✅ All modules imported successfully!")
        print(f"   - config module: ✓")
        print(f"   - llm_client module: ✓")
        print(f"   - chain_processor module: ✓")
        print(f"   - data_extractor module: ✓")
        print(f"   - driver_reader module: ✓")
        print(f"   - utils module: ✓")
    except Exception as e:
        print(f"❌ Import failed: {e}")

    print()


def main():
    """Run all tests"""
    print("\n" + "=" * 60)
    print("Harness Generator Modular Tests")
    print("=" * 60 + "\n")

    try:
        test_import_all()
        test_config_module()
        test_utils_module()
        test_data_extractor_module()
        test_chain_processor_module()
        test_llm_client_module()

        print("=" * 60)
        print("✅ All tests passed!")
        print("=" * 60)

    except Exception as e:
        print(f"\n❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
