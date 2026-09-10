#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Call Chain Processing Module
Responsible for parsing and filtering API call chains
"""

import re
from typing import List, Dict, Tuple, Optional


def filter_called_apis_by_chain(
    chain_components: List[str],
    calling_functions_details: List[Dict],
    normal_functions_details: List[Dict],
    location_function: Dict
) -> List[Dict]:
    """
    Strictly filter by call chain position (first->calling, middle->normal, last->target).
    Compatible with two chain element formats:
      1) "Foo"
      2) "Foo (/path/to/file.c:12:3)"
    If a detail item's location is a range "/path:a:b -> /path:c:d", then determine if "point falls within range".

    :param chain_components: Call chain component list
    :param calling_functions_details: Calling function details list
    :param normal_functions_details: Normal function details list
    :param location_function: Target function information
    :return: Filtered API list
    """
    # ---- helper functions ----
    def split_name_loc(s: str) -> Tuple[str, Optional[str]]:
        """
        Separate function name and location info
        Supported formats:
          1) Basic format: function_name (/path/file.c:line:col)
          2) Enhanced format: function_name (/path/file.c:line:col) [call_line:N]
        """
        s = s.strip()
        # Match enhanced format: function_name (location) [call_line:N]
        m = re.match(r'^(?P<name>.+?)\s*\((?P<loc>[^)]+)\)\s*\[call_line:\d+\]$', s)
        if m:
            return m.group('name').strip(), m.group('loc').strip()

        # Match basic format: function_name (location)
        m = re.match(r'^(?P<name>.+?)\s*\((?P<loc>[^)]+)\)$', s)
        if m:
            return m.group('name').strip(), m.group('loc').strip()

        # If neither matches, return original string
        return s, None

    def parse_point(loc: str) -> Tuple[str, int]:
        """Parse point location "/path/file.c:66:1" -> ("/path/file.c", 66)"""
        m = re.match(r'^(.*?):(\d+)(?::\d+)?$', loc.strip())
        if not m:
            return loc, -1
        return m.group(1), int(m.group(2))

    def parse_range(loc: str) -> Optional[Tuple[str, int, str, int]]:
        """Parse range "/path/file.c:66:1 -> /path/file.c:91:1" """
        parts = [p.strip() for p in loc.split("->")]
        if len(parts) != 2:
            return None
        f1, l1 = parse_point(parts[0])
        f2, l2 = parse_point(parts[1])
        return (f1, l1, f2, l2)

    def point_hits_range(point_loc: str, cand_loc: str) -> bool:
        """Check if point falls within range"""
        rng = parse_range(cand_loc)
        if not rng:
            return False
        pf, pl = parse_point(point_loc)
        f1, l1, f2, l2 = rng
        # Same file + line number falls in [l1,l2] (ignore column, allow l1==l2)
        if pf == f1 == f2 and l1 <= pl <= l2:
            return True
        return False

    def find_by_loc_or_name(
        name: str,
        loc: Optional[str],
        loc_to_table: Dict[str, Dict],
        name_to_table: Dict[str, Dict],
        full_list: List[Dict]
    ) -> Optional[Dict]:
        """Find function by location or name"""
        # 1) Exact location hit
        if loc and loc in loc_to_table:
            return loc_to_table[loc]

        # 2) Range contains hit (when chain is a point but candidate is a range)
        if loc:
            for item in full_list:
                cand = item.get("location")
                if cand and "->" in cand and point_hits_range(loc, cand):
                    return item

        # 3) Fallback to by name
        return name_to_table.get(name)

    # ---- build indexes ----
    name_to_calling = {api.get("function"): api for api in calling_functions_details}
    name_to_normal  = {f.get("function"): f for f in normal_functions_details}
    loc_to_calling  = {api.get("location"): api for api in calling_functions_details if api.get("location")}
    loc_to_normal   = {f.get("location"): f for f in normal_functions_details if f.get("location")}

    result, added_keys = [], set()
    n = len(chain_components)

    if n == 0:
        print("⚠️ Call chain component list is empty, returning empty result")
        return result

    for i, part in enumerate(chain_components):
        name, loc = split_name_loc(part)
        if not name:
            continue

        if i == n - 1:
            # Chain end -> target function
            entry = {
                "function": location_function.get("function", "unknown"),
                "definition": location_function.get("definition", ""),
                "location": location_function.get("location", ""),
                "source_code": location_function.get("source_code", ""),
                "used_composites": location_function.get("used_composites", []),
                "composite_definitions": location_function.get("composite_definitions", []),
                "used_typedefs": location_function.get("used_typedefs", []),
                "typedef_definitions": location_function.get("typedef_definitions", []),
                "comprehender_info": location_function.get("comprehender_info", ""),
                "matched_fuzz_drivers": location_function.get("matched_fuzz_drivers", [])
            }
        elif i == 0:
            # Chain start -> calling_functions_details
            hit = find_by_loc_or_name(name, loc, loc_to_calling, name_to_calling, calling_functions_details)
            entry = hit or {
                "function": name,
                "definition": "(Chain start function, not found in calling_functions_details)",
                "location": "", "source_code": "", "used_composites": [],
                "composite_definitions": [], "used_typedefs": [],
                "typedef_definitions": [], "comprehender_info": "",
                "matched_fuzz_drivers": []
            }
        else:
            # Chain middle -> normal_functions_details
            hit = find_by_loc_or_name(name, loc, loc_to_normal, name_to_normal, normal_functions_details)
            entry = hit or {
                "function": name,
                "definition": "(Chain middle function, not found in normal_functions_details)",
                "location": "", "source_code": "", "used_composites": [],
                "composite_definitions": [], "used_typedefs": [],
                "typedef_definitions": [], "comprehender_info": "",
                "matched_fuzz_drivers": []
            }

        key = entry.get("location") or entry.get("function")
        if key not in added_keys:
            result.append(entry)
            added_keys.add(key)

    return result
