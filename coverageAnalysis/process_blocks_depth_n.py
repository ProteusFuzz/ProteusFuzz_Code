#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Tuple, Optional

import os
from concurrent.futures import ProcessPoolExecutor, as_completed

# For Python 3.11+
try:
    import tomllib
# For Python < 3.11, requires 'pip install toml'
except ImportError:
    try:
        import toml as tomllib
    except ImportError:
        print("Error: please install the 'toml' library (pip install toml) or use Python 3.11+.", file=sys.stderr)
        sys.exit(1)

"""
Script purpose:
Using the TOML config, merge coverage data, call chain info, and static analysis metadata.
For each specified uncovered function, generate a "large block" containing details of itself and all
functions in its call chain.
"""

# ========================= 1. Config Loading and Initialization =========================

def load_config(config_path: Path) -> dict:
    """Load config from a TOML file path."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with open(config_path, "rb") as f:
        return tomllib.load(f)

def initialize_patterns(target_file_paths: List[str]) -> re.Pattern:
    """Build a regex pattern dynamically from target file paths to parse location ranges."""
    if not target_file_paths:
        raise ValueError("Config must specify at least one [file_mappings].target_source_file.")
    # Ensure backslashes in paths are escaped
    escaped_paths = [re.escape(str(Path(p))) for p in target_file_paths]
    paths_pattern = "|".join(escaped_paths)
    # Match patterns like /path/to/file.c:10:1 -> /path/to/file.c:20:5
    return re.compile(rf"^({paths_pattern}):(\d+):\d+\s*->\s*({paths_pattern}):(\d+):\d+$")


# ========================= 2. Utility Functions (low-level file/string handling) =========================

def parse_location(location: str) -> Tuple[Optional[str], Optional[int], Optional[int]]:
    desc_match = re.match(r'.+\(([^)]+)\)', location)
    if desc_match: location = desc_match.group(1)
    path_match = re.match(r'(.+):(\d+):(\d+)', location)
    if not path_match: return None, None, None
    return path_match.group(1), int(path_match.group(2)), int(path_match.group(3))

def parse_loc_range(loc_range: str, pattern: re.Pattern) -> Optional[Tuple[str, int, int]]:
    match = pattern.match(loc_range.strip())
    if not match: return None
    try:
        file_path, start, end = match.group(1), int(match.group(2)), int(match.group(4))
        return file_path, min(start, end), max(start, end)
    except (ValueError, IndexError): return None

def read_source_from_range(file_path: str, start_line: int, end_line: int) -> str:
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f: lines = f.readlines()
        start_idx, end_idx = max(0, start_line - 1), min(len(lines), end_line)
        numbered = [f"{i+1}: {lines[i]}" for i in range(start_idx, end_idx)]
        return ''.join(numbered).rstrip('\n')
    except Exception as e: return f"Failed to read source: {e}"

def read_precise_type_definition(file_path: str, start_line: int, start_col: int) -> str:
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = [line.rstrip('\n') for line in f.readlines()]
        start_idx = start_line - 1
        if not (0 <= start_idx < len(lines)): return f"Line {start_line} out of range"
        
        substr = lines[start_idx][max(0, start_col - 1):]
        if ';' in substr: return substr.split(';', 1)[0] + ';'
        
        full_def, brace_count = [substr], substr.count('{') - substr.count('}')
        idx = start_idx + 1
        while brace_count > 0 and idx < len(lines):
            line = lines[idx]
            full_def.append(line)
            brace_count += line.count('{') - line.count('}')
            idx += 1
        return '\n'.join(full_def)
    except Exception as e: return f"Failed to read definition: {e}"

def find_typedef_definition(file_path: str, typedef_name: str) -> str:
    """
    Find typedef definition in file
    """
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        # Remove comments
        cleaned = re.sub(r'//.*?$|/\*.*?\*/', '', content, flags=re.MULTILINE | re.DOTALL)

        # Direct match: typedef X name; or using name = ...;
        direct_pat = re.compile(
            rf'(?:^|\s)(typedef\s+.*?\b{re.escape(typedef_name)}\s*;|using\s+{re.escape(typedef_name)}\s*=\s*.*?;)',
            flags=re.DOTALL
        )
        m = direct_pat.search(cleaned)
        if m:
            return m.group(1).strip()

        return f"No typedef/using definition for '{typedef_name}' found in {Path(file_path).name}"

    except Exception as e:
        return f"Failed to find type alias: {e}"

# ========================= 3. Data Processing and Enrichment =========================
def process_composites_from_info(composite_names: List[str], info_json: Dict) -> List[Dict]:
    """Match composite_infos by (name, location); fallback to name; deduplicate by (type, location)."""
    details, seen = [], set()
    composite_infos: Dict = info_json.get("composite_infos", {})

    for comp in composite_names:
        # comp like "struct xyz (/path:line:col)" or "struct xyz"
        m = re.match(r'^(.*?)\s*(?:\(([^)]+)\))?$', comp.strip())
        name = (m.group(1).strip() if m else comp.strip())
        loc_hint = (m.group(2).strip() if m and m.group(2) else None)

        chosen = None
        # First, exact match by (name, location)
        for _, info in composite_infos.items():
            if info.get("name") == name and loc_hint and info.get("location") == loc_hint:
                chosen = info; break
        # Then, match by name
        if not chosen:
            for _, info in composite_infos.items():
                if info.get("name") == name:
                    chosen = info; break

        if chosen:
            tp = name
            loc = chosen.get("location", loc_hint or comp)
            defi = chosen.get("definition", "Definition not found")
        else:
            tp = name
            loc = (f"{name} ({loc_hint})" if loc_hint else comp)
            defi = "Not found in info.json"

        key = (tp, loc)
        if key not in seen:
            seen.add(key)
            details.append({"type": tp, "location": loc, "definition": defi})

    return details

def process_typedefs_from_info(typedef_names: List[str], info_json: Dict) -> List[Dict]:
    """Match typedefs by (alias, location); fallback to short name; deduplicate by (alias, location)."""
    details, seen = [], set()
    typedef_infos: Dict = info_json.get("typedef_infos", {})

    for td in typedef_names:
        m = re.match(r'^(.*?)\s*(?:\(([^)]+)\))?$', td.strip())
        alias = (m.group(1).strip() if m else td.strip())
        loc_hint = (m.group(2).strip() if m and m.group(2) else None)
        short = alias.split('::')[-1]

        chosen = None
        # First, exact match by (short, location)
        for _, info in typedef_infos.items():
            if info.get("name") == short and loc_hint and info.get("location") == loc_hint:
                chosen = info; break
        # Then, match by short name
        if not chosen:
            for _, info in typedef_infos.items():
                if info.get("name") == short:
                    chosen = info; break

        if chosen:
            loc = chosen.get("location", loc_hint or td)
            defi = chosen.get("definition", "Definition not found")
        else:
            loc = (f"{alias} ({loc_hint})" if loc_hint else td)
            defi = "Not found in info.json"

        key = (alias, loc)
        if key not in seen:
            seen.add(key)
            details.append({"alias": alias, "short_name": short, "location": loc, "definition": defi})

    return details


# ========================= 4. Core Data Structure Builders =========================
def build_meta_function_map(meta_json: Dict, loc_pattern: re.Pattern) -> defaultdict[List[Dict]]:
    func_map = defaultdict(list)
    def process_collection(collection: Dict):
        if not isinstance(collection, dict): return
        for func_info in collection.values():
            if isinstance(func_info, dict) and (loc_range := func_info.get("locRange")):
                if parsed := parse_loc_range(loc_range, loc_pattern):
                    if name := func_info.get("name", "").strip():
                        func_info["parsed_loc"] = parsed
                        func_map[name].append(func_info)
    process_collection(meta_json.get("functions", {}))
    for class_info in meta_json.get("classes", {}).values():
        process_collection(class_info.get("methods", {}))
    print(f"✅ Extracted {sum(len(v) for v in func_map.values())} blocks from {len(func_map)} functions in meta.json.")
    return func_map

def extract_short_func_name(full_name: str) -> str:
    name = re.sub(r'<.*?>', '', full_name)
    return (m.group(1) if (m := re.search(r'::([^:]+)$', name)) else name)

def build_line_to_block_maps(info_json: Dict, meta_func_map: defaultdict, target_files: List[str]) -> Tuple[Dict, Dict]:
    """Build maps keyed by (file_path, line) to avoid cross-file conflicts."""
    api_map, meta_map = {}, {}
    # API function map
    for api_block in info_json.get('function_infos', {}).values():
        if len(impl := api_block.get('impl_range', [])) >= 2:
            start_p, start_l, _ = parse_location(impl[0])
            end_p, end_l, _ = parse_location(impl[1])
            if start_p in target_files and end_p in target_files and start_l and end_l:
                for line in range(start_l, end_l + 1):
                    api_map[(start_p, line)] = api_block  # Use (file, line) as key
    # Non-API function map
    for blocks in meta_func_map.values():
        for block in blocks:
            if parsed := block.get("parsed_loc"):
                file_path, start_l, end_l = parsed
                for line in range(start_l, end_l + 1):
                    meta_map[(file_path, line)] = block  # Use (file, line) as key
    print(f"✅ Line maps built: API({len(api_map)} lines), normal({len(meta_map)} lines).")
    return api_map, meta_map

# ========================= 5. Core Logic (single block processing) =========================
def extract_source_with_bounded_window(
    file_path: str,
    func_start_line: int,
    func_end_line: int,
    call_site_line: Optional[int] = None,
    is_tail_function: bool = False
) -> str:
    """
    Extract source code with a bounded window strategy.

    :param file_path: Source file path
    :param func_start_line: Function start line
    :param func_end_line: Function end line
    :param call_site_line: Call site line (non-tail functions only)
    :param is_tail_function: Whether this is the tail (target) function
    :return: Extracted source code
    """
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
    except Exception as e:
        return f"Failed to read file: {e}"

    total_lines = func_end_line - func_start_line + 1

    # If tail function (target) or <= 150 lines, extract full function
    if is_tail_function or total_lines <= 150:
        start_idx = max(0, func_start_line - 1)
        end_idx = min(len(lines), func_end_line)
        numbered = [f"{i+1}: {lines[i]}" for i in range(start_idx, end_idx)]
        return ''.join(numbered).rstrip('\n')

    # For non-tail functions with >150 lines, use bounded window
    if call_site_line is not None and func_start_line <= call_site_line <= func_end_line:
        # Window start: 130 lines before call site, not before function start
        window_start = max(func_start_line, call_site_line - 130)
        # Window end: 20 lines after call site, not after function end
        window_end = min(func_end_line, call_site_line + 20)
    else:
        # If no valid call site, fall back to full function
        window_start = func_start_line
        window_end = func_end_line

    start_idx = max(0, window_start - 1)
    end_idx = min(len(lines), window_end)
    numbered = [f"{i+1}: {lines[i]}" for i in range(start_idx, end_idx)]
    return ''.join(numbered).rstrip('\n')


def process_single_function(
    func_name: str,
    is_api: bool,
    maps: Dict,
    info_json: Dict,
    current_file: Optional[str] = None,
    line_number: Optional[int] = None,
    is_tail_function: bool = False,
    chain_depth: Optional[int] = None,
    call_site_line: Optional[int] = None
) -> Dict:
    """Prefer precise lookup by (file, line). Use bounded window to extract source."""
    info, block = {"function": func_name}, None

    # Prefer precise lookup by (file, line)
    if line_number and current_file:
        key = (current_file, line_number)
        block = (maps['api_line'] if is_api else maps['meta_line']).get(key)

    # If precise lookup fails, fall back to name lookup (for call-chain functions)
    if not block:
        if is_api:
            block = maps['api_name'].get(func_name)
        else:
            short = extract_short_func_name(func_name.strip())
            if full_names := maps['meta_short_name'].get(short):
                # If multiple functions share the same name, pick the first
                block = maps['meta_full_name'].get(full_names[0], [{}])[0]
            elif func_name.strip() in maps['meta_full_name']:
                block = maps['meta_full_name'][func_name.strip()][0]

    if block:
        if is_api:
            src = "Failed to parse API source range"
            if len(impl := block.get('impl_range', [])) >= 2:
                path, start, _ = parse_location(impl[0])
                _, end, _ = parse_location(impl[1])
                if path in maps['target_files'] and start and end:
                    # API functions always extract full source
                    src = read_source_from_range(path, start, end)

            # Use info.json for composite and typedef processing
            info.update({
                'definition': block.get('signature', '?'),
                'location': block.get('location', '?'),
                'source_code': src,
                'used_composites': (c := block.get('used_composites', [])),
                'composite_definitions': process_composites_from_info(c, info_json),
                'used_typedefs': (t := block.get('used_typedefs', [])),
                'typedef_definitions': process_typedefs_from_info(t, info_json)
            })
        else:
            src = "Failed to parse function source range"
            if parsed := block.get('parsed_loc'):
                file_path, start_line, end_line = parsed
                # Apply bounded window using call_site_line parsed from chain string
                src = extract_source_with_bounded_window(
                    file_path, start_line, end_line,
                    call_site_line=call_site_line,
                    is_tail_function=is_tail_function
                )
            params = [f"{p.get('type', '?')} {p.get('name', f'p{i}')}" for i, p in enumerate(block.get('param', []))]
            info.update({'location': block.get('locRange', '?'), 'source_code': src, 'definition': f"{block.get('return', {}).get('type', 'void')} {func_name}({', '.join(params)})"})
    else:
        info.update({'definition': f"❌ Function info not found (name: {func_name}, file: {current_file}, line: {line_number})", 'source_code': "Implementation not found"})
    return info


# === Worker context and per-block execution ===
_WORK_CTX: Dict[str, object] = {}

def _worker_init(maps: Dict[str, object], info_json: Dict):
    """Pass large maps to worker once and reuse, avoiding repeated pickling per task."""
    _WORK_CTX["maps"] = maps
    _WORK_CTX["info_json"] = info_json

def _split_name_loc(s: str):
    """Parse node info in chain: 'name (file:line:col) [call_line:N]'
    Returns: (name, file_path, def_line, call_line)
    """
    m = re.match(r'^(.*?)\s*(?:\(([^)]+)\))?\s*(?:\[call_line:(\d+)\])?$', s.strip())
    if not m:
        return s.strip(), None, None, None

    raw_name = m.group(1).strip()
    loc = m.group(2)  # file:line:col
    call_line_str = m.group(3)  # call_line value

    simple = raw_name.split('::')[-1] if '::' in raw_name else raw_name

    f = None
    ln = None
    if loc:
        f, ln, _ = parse_location(loc)

    call_line = int(call_line_str) if call_line_str else None
    return simple, f, ln, call_line

def _process_one_block(block: Dict) -> Optional[Dict]:
    """Process a single block in a worker."""
    maps: Dict = _WORK_CTX["maps"]  # read-only
    info_json: Dict = _WORK_CTX["info_json"]  # read-only

    current_file = block.get('file')
    if not current_file:
        return None

    # Extract simple function name for output compatibility
    # If we have qualified_name, extract the last part for backward compatibility
    func_name = block.get('function', '').strip()
    if '::' in func_name:
        func_name = func_name.split('::')[-1]

    is_api = block.get('is_api', False)
    # Determine main function line: prefer start_line; otherwise first uncovered line
    line = block.get('start_line') or (int(block['uncovered_lines'][0].split('-')[0]) if block.get('uncovered_lines') else None)

    # Build the output structure
    big_module = {
        "file": block.get('file'),
        "function": func_name,  # Use simple name for compatibility
        "start_line": block.get('start_line'),
        "end_line": block.get('end_line'),
        "uncovered_lines": block.get('uncovered_lines', []),
        "is_api": is_api,
        "api_call_chains": block.get('api_call_chains', {}),
        "chain_count": block.get('chain_count', 0),
        **process_single_function(func_name, is_api, maps, info_json, current_file, line, is_tail_function=True),
        "calling_functions_details": [],
        "normal_functions_details": []
    }

    seen_api, seen_normal = set(), set()

    for depth_key, chains in block.get('api_call_chains', {}).items():
        if depth_key == "0":
            continue
        for chain_str in [c for c in chains if c != "no_api_chain"]:
            funcs = chain_str.split('->') if chain_str else []
            if not funcs:
                continue

            # Process each function in chain, extracting simple names
            first = True
            total_nodes = len([node for node in (chain_str.split('->') if chain_str else []) if node.strip()])
            for node_idx, node in enumerate((chain_str.split('->') if chain_str else [])):
                name, fpath, lno, call_line = _split_name_loc(node)
                # Determine whether this is the tail (last) function
                is_tail = (node_idx == total_nodes - 1)

                # For non-tail functions, use call_line as call site; for tail functions, use None
                effective_call_line = None if is_tail else call_line

                if first:
                    if name not in seen_api:
                        big_module["calling_functions_details"].append(
                            process_single_function(name, True, maps, info_json, fpath, lno, is_tail_function=is_tail, call_site_line=effective_call_line)
                        )
                        seen_api.add(name)
                    first = False
                else:
                    if name not in seen_normal:
                        big_module["normal_functions_details"].append(
                            process_single_function(name, False, maps, info_json, fpath, lno, is_tail_function=is_tail, call_site_line=effective_call_line)
                        )
                        seen_normal.add(name)

    return big_module


# ========================= 6. Orchestration =========================
def process_blocks(blocks: List[Dict], info_json: Dict, meta_json: Dict, target_files: List[str], loc_pattern: re.Pattern) -> List[Dict]:
    valid_blocks = [b for b in blocks if (b.get('chain_count', 0) > 0) or (b.get('is_api') is True)]
    if not valid_blocks: return []

    # Build global maps containing all target file info
    maps = {
        'api_name': {},
        'meta_full_name': build_meta_function_map(meta_json, loc_pattern),
        'meta_short_name': defaultdict(list),
        'target_files': target_files
    }
    for info in info_json.get('function_infos', {}).values():
        if full_name := info.get('name', '').strip():
            short_name = full_name.split('::')[-1]
            maps['api_name'][short_name] = info
    for full_name in maps['meta_full_name']:
        maps['meta_short_name'][extract_short_func_name(full_name)].append(full_name)
    maps['api_line'], maps['meta_line'] = build_line_to_block_maps(info_json, maps['meta_full_name'], target_files)

    # === Each block is processed independently; result order does not matter ===
    result: List[Dict] = []
    jobs = max(1, os.cpu_count() or 1)

    # If few tasks or only 1 core, run serially to avoid pool overhead
    if jobs == 1 or len(valid_blocks) <= 1:
        _WORK_CTX["maps"] = maps
        _WORK_CTX["info_json"] = info_json
        for b in valid_blocks:
            r = _process_one_block(b)
            if r: result.append(r)
        return result

    with ProcessPoolExecutor(max_workers=jobs, initializer=_worker_init, initargs=(maps, info_json)) as ex:
        futures = [ex.submit(_process_one_block, b) for b in valid_blocks]
        for fut in as_completed(futures):
            try:
                r = fut.result()
                if r: result.append(r)
            except Exception as e:
                # A single block failure should not terminate the whole run
                print(f"⚠️ Subtask failed: {e}", file=sys.stderr)

    return result

# ========================= 7. Main Entry Point =========================

def main():
    """Main script entry point."""
    try:
        # --- 1. Load config ---
        config = load_config(Path("config.toml"))
        print("✅ Config loaded successfully.")

        # --- 2. Extract paths and parameters from config ---
        output_dir = Path(config['general']['output_dir'])
        
        target_files_config = config['file_mappings']['target_source_file']
        if isinstance(target_files_config, str):
            target_files = [target_files_config]
        elif isinstance(target_files_config, list):
            target_files = target_files_config
        else:
            raise TypeError("'target_source_file' in config must be a string or list of strings.")

        input_blocks_path = output_dir / "api_chains_final_depth_n.json"
        info_json_path = Path(config['inputs']['info_json'])
        meta_json_path = Path(config['inputs']['meta_json'])
        output_path = output_dir / "process_blocks_depth_n.json"

        output_dir.mkdir(parents=True, exist_ok=True)
        
        # --- 3. Initialize ---
        locrange_pattern = initialize_patterns(target_files)
        print(f"🎯 Target files set: {len(target_files)}")

        # --- 4. Load data files ---
        print("⏳ Loading data files...")
        with open(input_blocks_path, 'r', encoding='utf-8') as f:
            precise_data = json.load(f)

        # Extract the call_chains array from the new format
        input_blocks = precise_data.get('call_chains', [])

        with open(info_json_path, 'r', encoding='utf-8') as f:
            info_data = json.load(f)
        with open(meta_json_path, 'r', encoding='utf-8') as f:
            meta_data = json.load(f)
        print("✅ All data files loaded.")

        # --- 5. Execute core processing ---
        print("\n=== Start processing function blocks (parallel) ===")
        result = process_blocks(input_blocks, info_data, meta_data, target_files, locrange_pattern)
        
        # --- 6. Save results ---
        print(f"\n⏳ Writing results to file: {output_path}...")
        with open(output_path, 'w', encoding='utf-8') as f: 
            json.dump(result, f, indent=2, ensure_ascii=False)

        print("\n=== ✅ Processing complete! ===")
        print(f"Generated {len(result)} merged blocks.")
        print(f"Output file: {output_path}")
        
    except FileNotFoundError as e:
        print("\n❌ Error: file not found. Check paths and filenames in config.toml.")
        print(f"   Details: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyError as e:
        print("\n❌ Error: missing required key(s) in config.toml.")
        print(f"   Missing key: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unexpected error during processing: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
