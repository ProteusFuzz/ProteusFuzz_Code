#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed task collection module
Scans JSON files in seed_* under reason_root, matches prompt.txt in prompt_root,
and locates corresponding blocks and chains in get_info_for_LLM.json to generate a task list.
"""

from dataclasses import dataclass
from typing import List, Dict, Optional, Set, Tuple
import json
import re
from pathlib import Path
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Skip-task logs
SKIP_LOG_FILE = "seed_task_skipped.log"
SKIP_SUMMARY_FILE = "seed_task_skipped_summary.json"


@dataclass
class SeedTask:
    """Seed generation task"""
    block_idx: int                      # Block index
    chain_index: int                    # Chain index (0-based)
    function_name: str                  # Target function name
    source_file: str                    # Source file path
    target_line: str                    # Target line number (first line)
    reason_json: Dict                   # Uncovered-reason JSON
    driver_examples: List[str]          # Multiple driver example code blocks
    json_path: str                      # Original JSON file path
    prompt_path: str                    # Corresponding prompt.txt path


class SkipLogger:
    """Logger for skipped tasks"""

    def __init__(self, log_file: str, summary_file: str):
        self.log_file = log_file
        self.summary_file = summary_file
        self.skipped_entries = []

        # Clear old logs
        with open(log_file, "w", encoding="utf-8") as f:
            f.write(f"# Seed task skip log - {self._timestamp()}\n")
            f.write("# Format: [time] [reason] JSON path - details\n\n")

    def log(self, reason: str, json_path: str, detail: str = ""):
        """Record a skipped entry"""
        entry = {
            "timestamp": self._timestamp(),
            "reason": reason,
            "json_path": json_path,
            "detail": detail
        }
        self.skipped_entries.append(entry)

        # Write log file
        with open(self.log_file, "a", encoding="utf-8") as f:
            log_line = f"[{entry['timestamp']}] [{reason}] {json_path}"
            if detail:
                log_line += f" - {detail}"
            f.write(log_line + "\n")

        # Emit console warning
        logger.warning(f"⚠️ Skipped task: {json_path} ({reason})")
        if detail:
            logger.warning(f"   Details: {detail}")

    def save_summary(self):
        """Save skipped-entry summary"""
        summary = {
            "total_skipped": len(self.skipped_entries),
            "by_reason": self._count_by_reason(),
            "entries": self.skipped_entries
        }

        with open(self.summary_file, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)

        logger.info(f"✅ Skipped-task summary saved: {self.summary_file}")
        logger.info(f"   Total skipped: {summary['total_skipped']}")
        for reason, count in summary['by_reason'].items():
            logger.info(f"   - {reason}: {count}")

    def _count_by_reason(self) -> Dict[str, int]:
        """Count entries by reason"""
        counts = {}
        for entry in self.skipped_entries:
            reason = entry['reason']
            counts[reason] = counts.get(reason, 0) + 1
        return counts

    @staticmethod
    def _timestamp() -> str:
        from datetime import datetime
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def parse_json_filename(filename: str) -> Optional[Tuple[int, str, int]]:
    """Parse filename by naming convention.

    Rule: <block_idx+1>_<function_name>_chain<chain_idx+1>.json
    Example: 31_file_buffer_chain2.json -> (30, "file_buffer", 1)
    Returns: (block_idx_zero_based, function_name, chain_index_zero_based)
    """
    pattern = r'^(\d+)_([^\s]+?)_chain(\d+)\.json$'
    match = re.match(pattern, filename)
    if not match:
        return None

    block_idx = int(match.group(1)) - 1  # convert to 0-based
    function_name = match.group(2)
    chain_index = int(match.group(3)) - 1
    return block_idx, function_name, chain_index


def normalize_chain(chain_str: str) -> List[str]:
    """Keep old interface for compatibility. Current logic no longer compares chains."""
    from harness_generator.uncovered_context import normalize_chain_from_string
    return normalize_chain_from_string(chain_str)


def extract_function_name_from_prompt(prompt_text: str) -> Optional[str]:
    """Extract function name from prompt.txt"""
    match = re.search(r'Function name:\s*(\S+)', prompt_text)
    return match.group(1) if match else None


def extract_uncovered_lines_from_prompt(prompt_text: str) -> Optional[List[str]]:
    """Extract uncovered lines from prompt.txt"""
    match = re.search(r'Uncovered lines:\s*(\[.*?\])', prompt_text, re.DOTALL)
    if not match:
        return None
    try:
        return json.loads(match.group(1))
    except json.JSONDecodeError:
        return None


def extract_api_chains_from_prompt(prompt_text: str) -> List[List[str]]:
    """
    Extract API call chains from prompt.txt and normalize
    Returns: [["func1", "func2"], ["func3", "func4"]]
    """
    # Precisely match content after "API call chains (if present):"
    # until (text or JSON) or newline
    match = re.search(r'API call chains \(if present\):\s*([^\n]+?)(?:\s*\(text or JSON\))?(?:\s*\n|$)',
                      prompt_text, re.IGNORECASE)
    if not match:
        return []

    chain_text = match.group(1).strip()

    # Try to parse as JSON array
    if chain_text.startswith('['):
        try:
            chain_list = json.loads(chain_text)
            return [normalize_chain(c) for c in chain_list if isinstance(c, str)]
        except json.JSONDecodeError:
            pass

    # Otherwise treat as a single chain
    normalized = normalize_chain(chain_text)
    return [normalized] if normalized else []


def extract_drivers_from_prompt(prompt_text: str) -> List[str]:
    """
    Extract all Driver Examples from prompt.txt
    Returns: [driver1_code_block, driver2_code_block, ...]
    """
    drivers = []
    pattern = re.compile(r'### Driver Example \d+:.*?\n(```c.*?```)', re.DOTALL)

    for match in pattern.finditer(prompt_text):
        driver_block = match.group(1).strip()
        drivers.append(driver_block)

    return drivers


def match_block_in_llm_json(
    function_name: str,
    uncovered_lines: List[str],
    expected_chain: List[str],
    llm_json_path: str
) -> Optional[Tuple[int, int, str]]:
    """
    Match block and chain in get_info_for_LLM.json

    :param function_name: function name
    :param uncovered_lines: uncovered lines list (from prompt.txt)
    :param expected_chain: expected chain (normalized function name sequence)
    :param llm_json_path: get_info_for_LLM.json path
    :return: (block_idx, chain_index, source_file) or None
    """
    with open(llm_json_path, 'r', encoding='utf-8') as f:
        blocks = json.load(f)

    for block_idx, block in enumerate(blocks):
        # Verify function name consistency
        if block.get("function") != function_name:
            continue

        # Verify uncovered-line match (at least one line matches)
        block_lines = block.get("uncovered_lines", [])
        if not any(line in block_lines for line in uncovered_lines):
            continue

        # Match chain: api_call_chains may be dict or list
        api_call_chains_obj = block.get("api_call_chains", {})

        # Flatten chains: if dict, collect all chains from values
        if isinstance(api_call_chains_obj, dict):
            api_call_chains = []
            for chains_list in api_call_chains_obj.values():
                if isinstance(chains_list, list):
                    api_call_chains.extend(chains_list)
        elif isinstance(api_call_chains_obj, list):
            api_call_chains = api_call_chains_obj
        else:
            api_call_chains = []

        # Match chain: length must be equal
        for chain_idx, chain_str in enumerate(api_call_chains):
            candidate_chain = normalize_chain(chain_str)

            # Require exact sequence length
            if len(candidate_chain) != len(expected_chain):
                continue

            # Compare function names one by one
            if candidate_chain == expected_chain:
                source_file = block.get("file", "")
                return (block_idx, chain_idx, source_file)

    return None


def collect_seed_tasks(
    reason_root: str,
    prompt_root: str,
    llm_json_path: str,
    skip_dirs: List[str],
    skip_logger: SkipLogger
) -> List[SeedTask]:
    """
    Collect all tasks that need seed generation

    :param reason_root: reason JSON root directory
    :param prompt_root: prompt.txt root directory
    :param llm_json_path: get_info_for_LLM.json path
    :param skip_dirs: directory names to skip
    :param skip_logger: skip logger
    :return: task list
    """
    tasks: List[SeedTask] = []
    reason_path = Path(reason_root)

    if not reason_path.exists():
        logger.error(f"❌ reason_root does not exist: {reason_root}")
        return tasks

    # Preload get_info_for_LLM.json to avoid repeated reads
    try:
        with open(llm_json_path, 'r', encoding='utf-8') as f:
            llm_blocks = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        logger.error(f"❌ Failed to read LLM JSON: {e}")
        return tasks

    # Iterate all seed_* directories
    seed_dirs = sorted(reason_path.glob("seed_*"))
    logger.info(f"📂 Found {len(seed_dirs)} seed_* directories")

    for seed_dir in seed_dirs:
        if not seed_dir.is_dir():
            continue

        # Skip specific directories
        if any(skip in str(seed_dir) for skip in skip_dirs):
            logger.info(f"⏭️  Skipping directory (in skip_dirs): {seed_dir.name}")
            continue

        logger.info(f"📁 Processing directory: {seed_dir.name}")

        # Iterate all JSON files in directory
        json_files = sorted(seed_dir.glob("*.json"))
        for json_file in json_files:
            json_path_str = str(json_file)

            # 1. Parse filename
            parsed = parse_json_filename(json_file.name)
            if not parsed:
                skip_logger.log("Invalid filename format", json_path_str,
                              f"Unable to parse: {json_file.name}")
                continue

            block_idx, function_name_from_filename, chain_index = parsed

            # 2. Read reason JSON
            try:
                with open(json_file, 'r', encoding='utf-8') as f:
                    reason_json = json.load(f)
            except (OSError, json.JSONDecodeError) as e:
                skip_logger.log("Failed to read reason JSON", json_path_str, str(e))
                continue

            # 3. Find matching work_* directories in prompt_root (exact block/chain match by naming rule)
            prompt_path = Path(prompt_root)
            pattern = f"work_{block_idx + 1}_{function_name_from_filename}_chain{chain_index + 1}.*"
            matching_dirs = list(prompt_path.rglob(pattern))

            if not matching_dirs:
                skip_logger.log("Missing prompt directory", json_path_str,
                              f"Not found: {pattern}")
                continue

            # Iterate matching directories to find the first containing prompt.txt
            prompt_file = None
            for work_dir in matching_dirs:
                candidate_prompt = work_dir / "prompt.txt"
                if candidate_prompt.exists():
                    prompt_file = candidate_prompt
                    break

            if not prompt_file:
                skip_logger.log("Missing prompt.txt", json_path_str,
                              f"Tried {len(matching_dirs)} directories")
                continue

            try:
                with open(prompt_file, 'r', encoding='utf-8') as f:
                    prompt_text = f.read()
            except OSError as e:
                skip_logger.log("Failed to read prompt.txt", json_path_str, str(e))
                continue

            # 4. Extract info from prompt.txt
            extracted_func = extract_function_name_from_prompt(prompt_text)
            extracted_lines = extract_uncovered_lines_from_prompt(prompt_text)
            driver_examples = extract_drivers_from_prompt(prompt_text)

            if not extracted_func:
                skip_logger.log("Failed to extract function name", json_path_str,
                              f"prompt: {prompt_file}")
                continue

            if not driver_examples:
                skip_logger.log("No driver examples", json_path_str,
                              f"prompt: {prompt_file}")
                continue

            # 5. Verify function name consistency (if mismatch, log and keep filename-derived name)
            if extracted_func != function_name_from_filename:
                skip_logger.log("Function name mismatch", json_path_str,
                              f"filename: {function_name_from_filename}, prompt: {extracted_func}")

            # 6. Use block index to fetch block and chain from JSON
            if block_idx < 0 or block_idx >= len(llm_blocks):
                skip_logger.log("Block index out of range", json_path_str,
                              f"block_idx={block_idx}, total_blocks={len(llm_blocks)}")
                continue

            block = llm_blocks[block_idx]

            # Get chain list (supports dict/list)
            api_call_chains_obj = block.get("api_call_chains", {})
            if isinstance(api_call_chains_obj, dict):
                api_call_chains = [c for v in api_call_chains_obj.values() if isinstance(v, list) for c in v]
            elif isinstance(api_call_chains_obj, list):
                api_call_chains = api_call_chains_obj
            else:
                api_call_chains = []

            if chain_index < 0 or chain_index >= len(api_call_chains):
                skip_logger.log("Chain index out of range", json_path_str,
                              f"chain_index={chain_index}, available_chains={len(api_call_chains)}")
                continue

            source_file = block.get("file", "")
            target_line = str(block.get("uncovered_lines", ["0"])[0]).split('-')[0]

            # 7. Create task
            task = SeedTask(
                block_idx=block_idx,
                chain_index=chain_index,
                function_name=function_name_from_filename,
                source_file=source_file,
                target_line=target_line,
                reason_json=reason_json,
                driver_examples=driver_examples,
                json_path=json_path_str,
                prompt_path=str(prompt_file)
            )
            tasks.append(task)
            logger.info(f"   ✅ {json_file.name} -> block{block_idx}_chain{chain_index}")

    return tasks


def main():
    """Test function"""
    import sys
    sys.path.insert(0, str(Path(__file__).parent))

    # Test config
    reason_root = "/root/cov_fuzz/cliTest/libmagic_uncovered_results_CLI_all_json_classification"
    prompt_root = "/root/cov_fuzz/cliTest/libmagic_uncovered_results_CLI"
    llm_json_path = "/root/cov_fuzz/coverageAnalysis/libmagic_18+6/get_info_for_LLM.json"
    skip_dirs = ["uncertain_execution_timeout", "uncertain_json_extraction_failed", "unknown_unknown"]

    skip_logger = SkipLogger(SKIP_LOG_FILE, SKIP_SUMMARY_FILE)

    tasks = collect_seed_tasks(reason_root, prompt_root, llm_json_path, skip_dirs, skip_logger)

    print(f"\n{'='*70}")
    print("Collection Summary")
    print(f"{'='*70}")
    print(f"Total tasks: {len(tasks)}")

    if tasks:
        print("\nFirst 5 tasks:")
        for i, task in enumerate(tasks[:5], 1):
            print(f"{i}. {Path(task.json_path).name}")
            print(f"   block={task.block_idx}, chain={task.chain_index}, "
                  f"func={task.function_name}")
            print(f"   Driver examples: {len(task.driver_examples)}")

    skip_logger.save_summary()
    print(f"\n{'='*70}")


if __name__ == "__main__":
    main()
