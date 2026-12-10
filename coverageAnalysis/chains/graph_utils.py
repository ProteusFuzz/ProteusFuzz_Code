#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from collections import deque, OrderedDict
from pathlib import Path
from typing import Dict, List, Set, Optional
import multiprocessing as mp

from .utils import logger

# Constants
MAX_CHAIN_DEPTH = 100

# Global variables for multiprocessing workers
_BFS_REV: Dict[str, Set[str]] = {}
_BFS_FILE_LOOKUP: Dict[str, Optional[str]] = {}
_BFS_ALLOWED: Optional[Set[str]] = None
_BFS_APIS: Set[str] = set()
_BFS_DEPTH: Optional[int] = None
_BFS_MAXCNT: Optional[int] = None

def _path_resolve(p: Optional[str]) -> Optional[str]:
    """Safely resolve path to absolute path"""
    if not p:
        return None
    try:
        return str(Path(p).resolve())
    except Exception:
        return p

def bfs_build_call_chains(reverse_call_graph: Dict[str, Set[str]],
                          file_lookup: Dict[str, Optional[str]],
                          target_func_usr: str,
                          api_usrs: Set[str],
                          allowed_files: Optional[Set[str]] = None,
                          limit_depth: Optional[int] = None,
                          limit_count: Optional[int] = None) -> List[List[str]]:
    """
    Build call chains from target function to API functions using BFS.
    Returns: Linked list of USRs list[list[str]], no string formatting here.
    """
    if limit_count is not None and limit_count <= 0:
        return []

    results: List[List[str]] = []
    need = float('inf') if limit_count is None else int(limit_count)

    q = deque([(target_func_usr, [target_func_usr], 0)])
    best_depth: Dict[str, int] = {target_func_usr: 0}

    allowed = set(map(_path_resolve, allowed_files)) if allowed_files else None

    def _usr_allowed(u: str) -> bool:
        if allowed is None:
            return True
        fp = _path_resolve(file_lookup.get(u))
        return fp in allowed if fp else False

    while q and need > 0:
        curr_usr, curr_chain, d = q.popleft()

        # Hit API: collect (BFS ensures shortest depth first)
        if curr_usr in api_usrs:
            results.append(curr_chain)
            need -= 1
            if need <= 0:
                break

        # Depth limit (edge count)
        if (limit_depth is not None and d >= limit_depth) or d >= MAX_CHAIN_DEPTH:
            continue

        for caller_usr in reverse_call_graph.get(curr_usr, ()):  # trace back caller
            if caller_usr in curr_chain:
                continue  # avoid cycles

            # Restriction: only allow callers within target_source_file scope
            if not _usr_allowed(caller_usr):
                continue

            new_depth = d + 1
            bd = best_depth.get(caller_usr)
            if bd is not None and new_depth >= bd:
                continue  # only extend if shorter

            best_depth[caller_usr] = new_depth
            q.append((caller_usr, [caller_usr] + curr_chain, new_depth))

    # Sort by length first: strictly shortest first
    results.sort(key=lambda c: (len(c) - 1,))

    # If truncation needed, do API rotation selection for diversity
    if limit_count is not None:
        k = int(limit_count)
        buckets = OrderedDict()  # API -> list[chain], preserve order of appearance
        for c in results:
            api = c[0]  # Top-level API USR
            buckets.setdefault(api, []).append(c)
        picked = []
        while len(picked) < k and any(buckets.values()):
            for api, lst in buckets.items():
                if lst:
                    picked.append(lst.pop(0))
                    if len(picked) == k:
                        break
        results = picked

    return results

def _init_bfs_worker(rev, file_lookup, allowed, apis, depth, maxcnt):
    """Initialize BFS worker process with global data"""
    global _BFS_REV, _BFS_FILE_LOOKUP, _BFS_ALLOWED, _BFS_APIS, _BFS_DEPTH, _BFS_MAXCNT
    _BFS_REV = rev
    _BFS_FILE_LOOKUP = file_lookup
    _BFS_ALLOWED = allowed
    _BFS_APIS = apis
    _BFS_DEPTH = depth
    _BFS_MAXCNT = maxcnt

def _bfs_worker(func_usr: str):
    """Worker function for parallel BFS processing"""
    chains = bfs_build_call_chains(
        _BFS_REV, _BFS_FILE_LOOKUP, func_usr, _BFS_APIS, _BFS_ALLOWED, _BFS_DEPTH, _BFS_MAXCNT
    )
    # Return USR chain directly; formatting handled by main process
    return (func_usr, chains)

def build_chains_for_func(reverse_graph, file_lookup, func_usr, api_usrs,
                          allowed_files, limit_depth, limit_count):
    """
    Build call chains for a single function.
    Wrapper for bfs_build_call_chains with simpler interface.
    """
    return bfs_build_call_chains(
        reverse_graph, 
        file_lookup, 
        func_usr, 
        api_usrs, 
        allowed_files, 
        limit_depth,
        limit_count
    )
