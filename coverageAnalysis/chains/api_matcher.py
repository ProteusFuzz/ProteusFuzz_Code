#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
from pathlib import Path
from typing import Dict, Set, List

from .models import FunctionInfo
from .utils import load_json

def _parse_loc_point(s: str):
    """'path:line[:col]' -> (abs_path, line); return (None, None) if invalid"""
    if not s or s.strip() == "<string>":
        return None, None
    m = re.match(r'^(.*?):(\d+)(?::\d+)?$', s.strip())
    if not m:
        return None, None
    try:
        return str(Path(m.group(1)).resolve()), int(m.group(2))
    except Exception:
        return None, None

def _same_file(a: str, b: str) -> bool:
    """Check if two file paths refer to the same file"""
    try:
        return str(Path(a).resolve()) == str(Path(b).resolve())
    except Exception:
        return (a or "") == (b or "")

def load_api_functions(api_json_path: str, target_files: List[str]):
    """
    Read api.json and build two indices:
      - by_qualified: "Exiv2::Key::write" / "Exiv2::cmpMetadataByKey" -> [candidates...]
      - by_short:     "write" / "cmpMetadataByKey"                    -> [candidates...]
    Each candidate source carries {header, location, decl_loc, full_name}
    """
    data = load_json(api_json_path)
    index = {"by_qualified": {}, "by_short": {}}

    def _push(d, k, v):
        d.setdefault(k, []).append(v)

    for header_path, funcs in (data or {}).items():
        for qual_name, entries in (funcs or {}).items():
            # qual_name may be "Exiv2::Key::write" or "Exiv2::cmpMetadataByKey"
            short = qual_name.split("::")[-1]
            for ent in (entries or []):
                c = {
                    "header": header_path,
                    "location": ent.get("loc"),
                    "decl_loc": ent.get("decl_loc"),
                    "full_name": qual_name,   # stored as-is
                    "short_name": short
                }
                _push(index["by_qualified"], qual_name, c)
                _push(index["by_short"], short, c)

    return index

def match_api_to_usr(api_index: Dict, functions: Dict[str, FunctionInfo]):
    """
    Matching order:
      1) First try fi.qualified_name against by_qualified:
         - If any candidate has valid location, must hit (file,line) exactly;
         - If all candidates have no valid location (e.g., '<string>'), use default.
      2) If 1) misses, try fi.name (short name) against by_short, same rules.
      3) If both steps fail, the function is not an API.

    Returns: (api_usrs: Set[str], api_usr_map: Dict)
    """
    api_usrs = set()
    api_usr_map = {}

    for usr, fi in functions.items():
        fi_file, fi_line = fi.file_path, fi.line
        matched = None

        # 1) Qualified name
        cands = (api_index.get("by_qualified") or {}).get(fi.qualified_name, [])
        if cands:
            valids = []
            for c in cands:
                p, ln = _parse_loc_point(c.get("location"))
                if p is not None and ln is not None:
                    valids.append(c)
                    if fi_file and _same_file(fi_file, p) and fi_line == ln:
                        matched = c
                        break
            # Has valid locations but no match -> consider not matched
            if matched is None and valids:
                pass
            elif matched is None and not valids:
                # Candidates have no valid location: use default
                matched = cands[0]

        # 2) Short name (try when qualified didn't match)
        if matched is None:
            cands = (api_index.get("by_short") or {}).get(fi.name, [])
            if cands:
                valids = []
                for c in cands:
                    p, ln = _parse_loc_point(c.get("location"))
                    if p is not None and ln is not None:
                        valids.append(c)
                        if fi_file and _same_file(fi_file, p) and fi_line == ln:
                            matched = c
                            break
                if matched is None and valids:
                    pass
                elif matched is None and not valids:
                    matched = cands[0]

        if matched:
            api_usrs.add(usr)
            api_usr_map[usr] = {
                "usr": usr,
                "qualified_name": fi.qualified_name,
                "full_name": matched.get("full_name") or fi.qualified_name or fi.name,
                "location": matched.get("location") or fi.location,
                "decl_loc": matched.get("decl_loc"),
                "header": matched.get("header")
            }

    return api_usrs, api_usr_map