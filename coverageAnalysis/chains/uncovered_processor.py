#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
import os
from collections import defaultdict
from bisect import bisect_right
from pathlib import Path
from typing import Dict, List, Set, Tuple
import multiprocessing as mp

from .models import FunctionInfo
from .utils import logger, group_consecutive_lines, create_synthetic_usr
from .graph_utils import build_chains_for_func, _init_bfs_worker, _bfs_worker

def _build_function_indices(functions: Dict[str, FunctionInfo]):
    """Build function indices for efficient lookup"""
    by_file: Dict[str, List[Tuple[str, FunctionInfo]]] = defaultdict(list)
    by_file_name: Dict[Tuple[str, str], List[Tuple[str, FunctionInfo]]] = defaultdict(list)
    by_file_qualified_suffix: Dict[Tuple[str, str], List[Tuple[str, FunctionInfo]]] = defaultdict(list)
    by_file_operator: Dict[str, List[Tuple[str, FunctionInfo]]] = defaultdict(list)

    for usr, fi in functions.items():
        f = str(Path(fi.file_path).resolve()) if fi.file_path else fi.file_path
        by_file[f].append((usr, fi))
        if fi.name:
            by_file_name[(f, fi.name)].append((usr, fi))
            if fi.name.startswith("operator"):
                by_file_operator[f].append((usr, fi))
        if fi.qualified_name:
            # Only store suffix name, for endswith('::func')
            name = fi.qualified_name.split("::")[-1]
            by_file_qualified_suffix[(f, name)].append((usr, fi))

    return by_file, by_file_name, by_file_qualified_suffix, by_file_operator

def process_uncovered_functions(uncovered_data, functions_data, functions: Dict[str, FunctionInfo],
                               reverse_call_graph: Dict[str, Set[str]],
                               api_usrs: Set[str], target_files: List[str], args,
                               call_site_metadata: Dict[str, List[Tuple[str, int]]] = None):
    """Process uncovered functions with graceful fallback for unmatchable cases
       Optimization: Use inverted index + optional multiprocessing parallel BFS
    """
    results = []
    unmatched_stats = {"lambda": 0, "operator": 0, "other": 0}

    # Allowed file set (absolute paths)
    allowed_files = set(map(lambda p: str(Path(p).resolve()), target_files or []))

    # Pre-build inverted index for faster matching
    by_file, by_file_name, by_file_qualified_suffix, by_file_operator = _build_function_indices(functions)

    # --- Prepare for BFS parallelization ---
    want_parallel = max(1, int(getattr(args, 'jobs', 1))) > 1
    tasks: List[str] = []  # func_usr list

    # To maintain output order consistent with original logic, record placeholders
    pack_list = []  # (file_path, func_name, s, e, uncovered_ranges, func_usr)

    for file_data in uncovered_data:
        file_path = file_data.get("file")
        if file_path not in target_files:
            continue

        # This file's function list (from functions.json)
        file_functions = functions_data.get(file_path, [])

        # 1) Preprocess: build interval table sorted by start line
        ranges = []     # [(start, end, func_dict)]
        starts = []     # [start,...] for binary search
        for func in file_functions:
            if "line_range" in func and len(func["line_range"]) >= 2:
                s, e = func["line_range"]
                ranges.append((s, e, func))
        ranges.sort(key=lambda x: x[0])
        starts = [s for s, _, _ in ranges]

        def find_func_by_line(line: int):
            """Binary search to find function containing line; return None if not found"""
            i = bisect_right(starts, line) - 1
            if i >= 0:
                s, e, f = ranges[i]
                if s <= line <= e:
                    return f
            return None

        # 2) Aggregate uncovered lines for each function (use (name,start,end) as key to avoid name conflicts)
        func_uncovered: Dict[Tuple[str, int, int], List[int]] = defaultdict(list)
        for line in file_data.get("uncovered_lines", []):
            f = find_func_by_line(line)
            if f and "line_range" in f and len(f["line_range"]) >= 2:
                s, e = f["line_range"]
                func_uncovered[(f["name"], s, e)].append(line)

        # 3) Process each target function
        file_abs = str(Path(file_path).resolve())
        for (func_name, s, e), lines in func_uncovered.items():
            # Helper functions
            def _resolve(p):
                try:
                    return str(Path(p).resolve())
                except Exception:
                    return p or ""

            def _samefile_loose(a, b):
                try:
                    if a and b and os.path.exists(a) and os.path.exists(b):
                        if os.path.samefile(a, b):
                            return True
                except Exception:
                    pass
                if _resolve(a) == _resolve(b):
                    return True
                try:
                    return Path(a).name == Path(b).name
                except Exception:
                    return (a or "") == (b or "")

            def _median(xs):
                xs = sorted(xs)
                return xs[len(xs)//2] if xs else None

            func_usr = None

            # ---- 1) lambda: parse exact (file,line) from name, match operator* definition ----
            if func_name.startswith("(lambda at"):
                m = re.search(r"\((.*?):(\d+)(?::\d+)?\)", func_name)
                if m:
                    want_file = _resolve(m.group(1))
                    want_line = int(m.group(2))
                    for usr, fi in by_file_operator.get(want_file, []):
                        if _samefile_loose(fi.file_path, want_file) and fi.line == want_line and fi.name.startswith("operator"):
                            func_usr = usr
                            break

            # ---- 2) Strict match: same file (loose check) + same name + definition line in [s,e] ----
            if not func_usr:
                for usr, fi in by_file_name.get((file_abs, func_name), []):
                    if _samefile_loose(fi.file_path, file_abs) and s <= fi.line <= e:
                        func_usr = usr
                        break

            # ---- 3) Qualified name fallback: ends with '::func_name' + line in [s,e] ----
            if not func_usr:
                for usr, fi in by_file_qualified_suffix.get((file_abs, func_name), []):
                    if _samefile_loose(fi.file_path, file_abs) and s <= fi.line <= e:
                        func_usr = usr
                        break

            # ---- 4) operator* fallback: same file + line in range, pick closest to "median" of uncovered lines ----
            if not func_usr and func_name.startswith("operator"):
                cands = [(usr, fi) for usr, fi in by_file_operator.get(file_abs, [])
                         if _samefile_loose(fi.file_path, file_abs) and fi.name.startswith("operator") and s <= fi.line <= e]
                if cands:
                    mid = _median(lines)
                    if mid is not None:
                        func_usr = min(cands, key=lambda uf: abs(uf[1].line - mid))[0]

            # ---- 5) Slight line range deviation fallback: same file + same name, allow |fi.line - s| <= 5 or pick closest ----
            if not func_usr:
                near = [(usr, fi) for usr, fi in by_file_name.get((file_abs, func_name), []) if _samefile_loose(fi.file_path, file_abs)]
                if near:
                    tight = [(usr, fi) for usr, fi in near if abs(fi.line - s) <= 5]
                    if tight:
                        func_usr = min(tight, key=lambda uf: abs(uf[1].line - s))[0]
                    else:
                        func_usr = min(near, key=lambda uf: abs(uf[1].line - s))[0]

            # ---- Fallback: create synthetic USR when cannot match ----
            if not func_usr:
                is_lambda = func_name.startswith("(lambda")
                is_operator = func_name.startswith("operator()")

                if is_lambda:
                    unmatched_stats["lambda"] += 1
                elif is_operator:
                    unmatched_stats["operator"] += 1
                else:
                    unmatched_stats["other"] += 1

                func_usr = create_synthetic_usr(file_path, func_name, s)

                results.append({
                    "file": file_path,
                    "function": func_name,
                    "function_usr": func_usr,
                    "qualified_name": func_name,
                    "start_line": s,
                    "end_line": e,
                    "uncovered_lines": group_consecutive_lines(lines),
                    "is_api": False,
                    "api_call_chains": {},
                    "chain_count": 0
                })
                continue

            # Record pack for parallelization
            pack_list.append((file_path, func_name, s, e, group_consecutive_lines(lines), func_usr))
            if want_parallel:
                tasks.append(func_usr)
            else:
                # Serial direct computation (return USR chains)
                file_lookup = {u: (fi.file_path if isinstance(fi, FunctionInfo) else fi.get('file_path')) 
                              for u, fi in functions.items()}
                chains_usr = build_chains_for_func(
                    reverse_call_graph,
                    file_lookup,
                    func_usr,
                    api_usrs,
                    allowed_files,
                    limit_depth=args.depth,
                    limit_count=args.max_chains_per_func
                )

                # Convert USR chain to readable string (with precise location and call site line number)
                chain_strs = []
                for chain in chains_usr:
                    chain_names = []
                    for i, usr in enumerate(chain):
                        fi = functions.get(usr)
                        if not fi:
                            continue
                        node_name = (fi.name or fi.qualified_name or usr)
                        node_loc  = (fi.location or f"{fi.file_path}:{fi.line}:0") if fi.file_path else ""

                        # Find call site line number where current function calls the next function
                        call_site_line = None
                        if i < len(chain) - 1 and call_site_metadata:  # Not chain tail
                            current_usr = usr
                            next_usr = chain[i + 1]
                            if current_usr in call_site_metadata:
                                # call_site_metadata[current_usr] = [(callee_usr, call_line), ...]
                                for callee_usr, call_line in call_site_metadata[current_usr]:
                                    if callee_usr == next_usr:
                                        call_site_line = call_line
                                        break

                        # Format: "func_name (file:line:col) [call_line: N]"
                        if call_site_line is not None:
                            chain_names.append(f"{node_name} ({node_loc}) [call_line:{call_site_line}]" if node_loc else f"{node_name} [call_line:{call_site_line}]")
                        else:
                            chain_names.append(f"{node_name} ({node_loc})" if node_loc else node_name)
                    if chain_names:
                        chain_strs.append("->".join(chain_names))

                depth_buckets = {"0": [], "1": [], "2-5": [], "6-10": [], ">10": []}
                for chain_str in chain_strs:
                    parts = chain_str.split("->")
                    d = len(parts) - 1
                    if d == 0:
                        depth_buckets["0"].append(chain_str)
                    elif d == 1:
                        depth_buckets["1"].append(chain_str)
                    elif 2 <= d <= 5:
                        depth_buckets["2-5"].append(chain_str)
                    elif 6 <= d <= 10:
                        depth_buckets["6-10"].append(chain_str)
                    else:
                        depth_buckets[">10"].append(chain_str)

                is_api = func_usr in api_usrs
                results.append({
                    "file": file_path,
                    "function": func_name,
                    "function_usr": func_usr,
                    "qualified_name": functions[func_usr].qualified_name,
                    "start_line": s,
                    "end_line": e,
                    "uncovered_lines": group_consecutive_lines(lines),
                    "is_api": is_api,
                    "api_call_chains": {k: v for k, v in depth_buckets.items() if v},
                    "chain_count": len(chain_strs)
                })

    # --- Parallel BFS ---
    if want_parallel and pack_list:
        logger.info(f"Parallel BFS over {len(pack_list)} functions with {args.jobs} workers...")
        file_lookup = {u: (fi.file_path if isinstance(fi, FunctionInfo) else fi.get('file_path')) 
                      for u, fi in functions.items()}
        with mp.Pool(
            processes=args.jobs,
            initializer=_init_bfs_worker,
            initargs=(
                reverse_call_graph,
                file_lookup,
                allowed_files,
                api_usrs,
                args.depth,
                args.max_chains_per_func,
            ),
        ) as pool:
            worker_out = pool.map(_bfs_worker, tasks)

        # Aggregate output
        out_map = {usr: chains_usr for usr, chains_usr in worker_out}
        for (file_path, func_name, s, e, uc_ranges, func_usr) in pack_list:
            chains_usr = out_map.get(func_usr, [])
            # Convert USR chain to readable string (with precise location and call site line number)
            chain_strs = []
            for chain in chains_usr:
                chain_names = []
                for i, usr in enumerate(chain):
                    fi = functions.get(usr)
                    if not fi:
                        continue
                    node_name = (fi.name or fi.qualified_name or usr)
                    node_loc  = (fi.location or f"{fi.file_path}:{fi.line}:0") if fi.file_path else ""

                    # Find call site line number where current function calls the next function
                    call_site_line = None
                    if i < len(chain) - 1 and call_site_metadata:  # Not chain tail
                        current_usr = usr
                        next_usr = chain[i + 1]
                        if current_usr in call_site_metadata:
                            # call_site_metadata[current_usr] = [(callee_usr, call_line), ...]
                            for callee_usr, call_line in call_site_metadata[current_usr]:
                                if callee_usr == next_usr:
                                    call_site_line = call_line
                                    break

                    # Format: "func_name (file:line:col) [call_line: N]"
                    if call_site_line is not None:
                        chain_names.append(f"{node_name} ({node_loc}) [call_line:{call_site_line}]" if node_loc else f"{node_name} [call_line:{call_site_line}]")
                    else:
                        chain_names.append(f"{node_name} ({node_loc})" if node_loc else node_name)
                if chain_names:
                    chain_strs.append("->".join(chain_names))

            depth_buckets = {"0": [], "1": [], "2-5": [], "6-10": [], ">10": []}
            for chain_str in chain_strs:
                parts = chain_str.split("->")
                d = len(parts) - 1
                if d == 0:
                    depth_buckets["0"].append(chain_str)
                elif d == 1:
                    depth_buckets["1"].append(chain_str)
                elif 2 <= d <= 5:
                    depth_buckets["2-5"].append(chain_str)
                elif 6 <= d <= 10:
                    depth_buckets["6-10"].append(chain_str)
                else:
                    depth_buckets[">10"].append(chain_str)

            is_api = func_usr in api_usrs
            results.append({
                "file": file_path,
                "function": func_name,
                "function_usr": func_usr,
                "qualified_name": functions.get(func_usr).qualified_name if func_usr in functions else func_name,
                "start_line": s,
                "end_line": e,
                "uncovered_lines": uc_ranges,
                "is_api": is_api,
                "api_call_chains": {k: v for k, v in depth_buckets.items() if v},
                "chain_count": len(chain_strs)
            })

    return results, unmatched_stats