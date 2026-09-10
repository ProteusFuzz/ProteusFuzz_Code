#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Set, Tuple, Optional
import multiprocessing as mp

import clang.cindex as clang
from clang.cindex import CursorKind

from .models import FunctionInfo
from .utils import logger

# Initialize clang (adjust based on actual environment)
try:
    if Path("/usr/lib/llvm-18/lib/libclang.so").exists():
        clang.Config.set_library_file("/usr/lib/llvm-18/lib/libclang.so")
    elif Path("/usr/lib/llvm-18/lib").exists():
        clang.Config.set_library_path("/usr/lib/llvm-18/lib")
    elif Path("/usr/lib/llvm-17/lib/libclang.so").exists():
        clang.Config.set_library_file("/usr/lib/llvm-17/lib/libclang.so")
    elif Path("/usr/lib/llvm-17/lib").exists():
        clang.Config.set_library_path("/usr/lib/llvm-17/lib")
except Exception:
    pass

class CallGraphBuilder:
    """Builds precise call graph using libclang (robust compile_commands handling)"""

    _DROP_PREFIXES = ("-o", "-MF", "-MT", "-MQ", "-install_name", "-exported_symbols_list")
    _DROP_FLAGS = {
        "-c", "-M", "-MM", "-MD", "-MMD", "-MP", "-MDd", "--serialize-diagnostics",
        "-fsyntax-only"
    }

    def __init__(self, compile_commands_path: str, allowed_files: Optional[Set[str]] = None):
        self.index = clang.Index.create()

        cc_path = Path(compile_commands_path)
        cc_dir = cc_path if cc_path.is_dir() else cc_path.parent
        self.compile_db = clang.CompilationDatabase.fromDirectory(str(cc_dir))

        self.functions: Dict[str, FunctionInfo] = {}
        self.call_graph: Dict[str, Set[str]] = defaultdict(set)
        self.reverse_call_graph: Dict[str, Set[str]] = defaultdict(set)
        # New: capture call site metadata (Caller USR -> [(Callee USR, call_line), ...])
        self.call_site_metadata: Dict[str, List[Tuple[str, int]]] = defaultdict(list)

        # Restriction: only allow files within target_source_file as nodes for chain building
        self.allowed_files: Optional[Set[str]] = (
            set(map(lambda p: str(Path(p).resolve()), allowed_files)) if allowed_files else None
        )

        # Index from filename to command for fallback matching
        try:
            self._cmd_index = {}
            for cmd in self.compile_db.getAllCompileCommands():
                src = Path(cmd.filename)
                self._cmd_index.setdefault(src.name, []).append(cmd)
        except Exception:
            self._cmd_index = {}

    def _normalize_args(self, cmd) -> Tuple[str, List[str]]:
        """
        - Normalize -I/-isystem to absolute paths (based on cmd.directory)
        - Keep -D/-U/-include and other parsing-related arguments
        - Append -I <cmd.directory>
        """
        basedir = Path(cmd.directory)
        src_abs = Path(cmd.filename).resolve()
        raw_args = list(cmd.arguments)[1:]  # skip the compiler itself
        norm: List[str] = []

        _SRC_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".C", ".m", ".mm", ".s", ".S"}

        it = iter(raw_args)
        while True:
            try:
                a = next(it)
            except StopIteration:
                break

            # Skip target/dependency/diagnostic output
            if a == "-o":
                _ = next(it, None);  continue
            if a in self._DROP_FLAGS:
                continue
            if a in {"-MF", "-MT", "-MQ"}:
                _ = next(it, None);  continue
            if a.startswith(self._DROP_PREFIXES):
                continue

            # Skip input source file to avoid conflict with parse(path=...)
            if a == str(src_abs) or a == Path(cmd.filename).name:
                continue
            try:
                pa = Path(a)
                if pa.suffix in _SRC_SUFFIXES:
                    ra = (pa if pa.is_absolute() else (basedir / pa)).resolve()
                    if ra == src_abs or ra.exists():
                        continue
            except Exception:
                pass

            # Normalize -I / -isystem (pair & concatenated)
            if a in ("-I", "-isystem"):
                v = next(it, "")
                v_abs = str((basedir / v).resolve())
                norm.extend([a, v_abs])
                continue
            if a.startswith("-I") and len(a) > 2:
                v_abs = str((basedir / a[2:]).resolve())
                norm.append("-I" + v_abs)
                continue
            if a.startswith("-isystem") and len(a) > len("-isystem"):
                v_abs = str((basedir / a[len("-isystem"):]).resolve())
                norm.append("-isystem" + v_abs)
                continue

            # Keep others (-D/-U/-include/...)
            norm.append(a)

        # Append base directory for resolving relative includes
        norm.extend(["-I", str(basedir.resolve())])
        return str(basedir.resolve()), norm

    def _pick_command_for(self, file_path: str):
        """Prefer absolute path matching; fallback to filename match first entry"""
        abs_path = str(Path(file_path).resolve())
        cmds = self.compile_db.getCompileCommands(abs_path)
        if cmds:
            return cmds[0]
        name = Path(file_path).name
        cand = self._cmd_index.get(name, [])
        if cand:
            return cand[0]
        return None

    def analyze_file(self, file_path):
        """Analyze a single source file (remove source file args + normalize includes + retry)"""
        try:
            cmd = self._pick_command_for(file_path)
            if not cmd:
                logger.warning(f"No compilation commands found for {file_path}")
                return

            basedir, args = self._normalize_args(cmd)

            # Try 1: use compilation database parameters
            logger.info("[clang attempt #1] " + " ".join(args))
            opts = clang.TranslationUnit.PARSE_DETAILED_PROCESSING_RECORD
            try:
                tu = self.index.parse(file_path, args=args, options=opts)
            except clang.TranslationUnitLoadError:
                tu = None

            # If failed, try 2: add common parameters (source dir, lang/standard, resource-dir, common system includes)
            if tu is None:
                def _find_resource_dir():
                    roots = sorted(Path("/usr/lib").glob("llvm-*/lib/clang/*/include"), reverse=True)
                    for inc in roots:
                        if (inc / "stdarg.h").exists():
                            return str(inc.parent)
                    return None

                args2 = list(args)
                src_dir = str(Path(file_path).resolve().parent)
                args2 += ["-I", src_dir, "-x", "c", "-std=c99", "-ferror-limit=0"]
                for d in ("/usr/include", "/usr/local/include", "/usr/include/SDL2", "/usr/include/SDL"):
                    if Path(d).exists():
                        args2 += ["-isystem", d]
                rd = _find_resource_dir()
                if rd:
                    args2 += ["-resource-dir", rd]

                logger.info("[clang attempt #2] " + " ".join(args2))
                tu = self.index.parse(file_path, args=args2, options=opts)

            # Print diagnostics and traverse
            for d in tu.diagnostics:
                logger.warning(f"[clang] {d.severity} {d.location}: {d.spelling}")

            self._traverse_ast(tu.cursor, file_path)

        except Exception as e:
            logger.error(f"Error analyzing {file_path}: {e}")

    def _traverse_ast(self, cursor, target_file: str):
        # Only keep definitions in target source file (not cross header files)
        if cursor.location.file and str(cursor.location.file) != target_file:
            return

        # Only consider recording when "current node's file == target file"
        cur_file = str(cursor.location.file) if cursor.location and cursor.location.file else None
        in_target = (cur_file == target_file)

        # 1) Regular function/method/constructor/destructor
        if cursor.kind in (CursorKind.FUNCTION_DECL, CursorKind.CXX_METHOD,
                        CursorKind.CONSTRUCTOR, CursorKind.DESTRUCTOR):
            # For CXX_METHOD's operator* (especially lambda's operator()), relax: record even if not is_definition
            is_op = (cursor.kind == CursorKind.CXX_METHOD and (cursor.spelling or "").startswith("operator"))
            if in_target and (cursor.is_definition() or is_op):
                func_info = FunctionInfo(cursor)
                self.functions[func_info.usr] = func_info
                self._find_calls_in_function(cursor, func_info.usr)

        # 2) Function template: record regardless of is_definition
        elif cursor.kind == CursorKind.FUNCTION_TEMPLATE:
            if in_target:
                func_info = FunctionInfo(cursor)
                self.functions[func_info.usr] = func_info
                # Don't find calls in the template entity itself; calls happen in instantiated function body

        for child in cursor.get_children():
            self._traverse_ast(child, target_file)

    def _find_calls_in_function(self, func_cursor, caller_usr: str):
        for descendant in func_cursor.walk_preorder():
            if descendant.kind == CursorKind.CALL_EXPR:
                called = descendant.referenced
                if called and called.kind in (CursorKind.FUNCTION_DECL, CursorKind.CXX_METHOD,
                                              CursorKind.CONSTRUCTOR, CursorKind.DESTRUCTOR):
                    callee_usr = called.get_usr()
                    # Capture call site line number
                    call_line = descendant.location.line if descendant.location else 0
                    # Add to call graph
                    self.call_graph[caller_usr].add(callee_usr)
                    self.reverse_call_graph[callee_usr].add(caller_usr)
                    # Record call site metadata
                    self.call_site_metadata[caller_usr].append((callee_usr, call_line))

# -------------------------- Parallel helpers --------------------------

def _analyze_file_collect(args):
    """Worker: Build function info and edges for single file"""
    compile_commands_path, allowed_files, target_file = args
    try:
        builder = CallGraphBuilder(compile_commands_path, allowed_files)
        builder.analyze_file(target_file)
        # Serialize
        funcs = {usr: fi.to_dict() for usr, fi in builder.functions.items()}
        edges = [(caller, callee) for caller, cset in builder.call_graph.items() for callee in cset]
        # Serialize call site metadata
        call_site_meta = {caller: callees for caller, callees in builder.call_site_metadata.items()}
        return (funcs, edges, call_site_meta)
    except Exception as e:
        logger.error(f"Worker analyze failed for {target_file}: {e}")
        return ({}, [], {})

def build_call_graph(compile_commands_path: str, allowed_files: Set[str],
                     target_files: List[str], jobs: int):
    """
    Build call graph from target files using parallel or serial processing.
    Returns: (functions, call_graph, reverse_call_graph, call_site_metadata)
    """
    logger.info("Building call graph with libclang...")

    if jobs > 1:
        logger.info(f"Using parallel AST analysis with {jobs} workers...")
        with mp.Pool(processes=jobs) as pool:
            job_args = [(compile_commands_path, allowed_files, tf) for tf in target_files]
            parts = pool.map(_analyze_file_collect, job_args)

        # Merge
        merged_functions: Dict[str, FunctionInfo] = {}
        merged_call_graph: Dict[str, Set[str]] = defaultdict(set)
        merged_reverse_graph: Dict[str, Set[str]] = defaultdict(set)
        merged_call_site_meta: Dict[str, List[Tuple[str, int]]] = defaultdict(list)

        def _merge_fi(dst: Dict[str, FunctionInfo], fi_dict: Dict[str, dict]):
            for usr, d in fi_dict.items():
                # First time or keep the better one (prefer is_definition / non-empty path)
                if usr not in dst:
                    obj = FunctionInfo(None)
                    obj.usr = d.get('usr', usr)
                    obj.name = d.get('name', '')
                    obj.qualified_name = d.get('qualified_name', d.get('name', usr))
                    obj.location = d.get('location', '')
                    obj.file_path = d.get('file_path', '')
                    obj.line = d.get('line', 0)
                    obj.is_definition = bool(d.get('is_definition', False))
                    dst[usr] = obj
                else:
                    obj = dst[usr]
                    if (not obj.is_definition) and d.get('is_definition', False):
                        obj.is_definition = True
                    if not obj.file_path and d.get('file_path'):
                        obj.file_path = d['file_path']
                    if not obj.location and d.get('location'):
                        obj.location = d['location']
                    if not obj.qualified_name and d.get('qualified_name'):
                        obj.qualified_name = d['qualified_name']
                    if not obj.name and d.get('name'):
                        obj.name = d['name']

        for funcs_part, edges_part, call_site_part in parts:
            _merge_fi(merged_functions, funcs_part)
            for caller, callee in edges_part:
                merged_call_graph[caller].add(callee)
                merged_reverse_graph[callee].add(caller)
            # Merge call site metadata
            for caller, callees in call_site_part.items():
                merged_call_site_meta[caller].extend(callees)

        return merged_functions, merged_call_graph, merged_reverse_graph, merged_call_site_meta
    else:
        # Serial
        builder = CallGraphBuilder(compile_commands_path, allowed_files)
        for target_file in target_files:
            logger.info(f"Analyzing {target_file}...")
            builder.analyze_file(target_file)

        return builder.functions, builder.call_graph, builder.reverse_call_graph, builder.call_site_metadata