#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import logging
import argparse
import re, os
from collections import defaultdict, deque
from pathlib import Path
from bisect import bisect_right
from typing import Dict, List, Set, Tuple, Optional

# NEW: multiprocessing
import multiprocessing as mp

# libclang imports
import clang.cindex as clang
from clang.cindex import CursorKind

# Initialize clang (按实际环境调整)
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

# toml support
try:
    import tomllib  # Python 3.11+
except ImportError:
    import toml as tomllib

# -------------------------- Logging (colored) --------------------------
RESET = "\033[0m"
RED = "\033[31m"
YELLOW = "\033[33m"

class ColorFormatter(logging.Formatter):
    def format(self, record):
        s = super().format(record)
        if record.levelno >= logging.ERROR:
            return f"{RED}{s}{RESET}"
        elif record.levelno >= logging.WARNING:
            return f"{YELLOW}{s}{RESET}"
        return s

# install colored formatter with minimal intrusion
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
_root = logging.getLogger()
if _root.handlers:
    for _h in _root.handlers:
        fmt = getattr(getattr(_h, 'formatter', None), '_fmt', "%(asctime)s - %(levelname)s - %(message)s")
        _h.setFormatter(ColorFormatter(fmt))
else:
    _h = logging.StreamHandler()
    _h.setLevel(logging.INFO)
    _h.setFormatter(ColorFormatter("%(asctime)s - %(levelname)s - %(message)s"))
    _root.addHandler(_h)

logger = logging.getLogger(__name__)

MAX_CHAIN_DEPTH = 100

# -------------------------- Utilities --------------------------
def load_config(config_path="config.toml"):
    with open(config_path, "rb") as f:
        return tomllib.load(f)

def load_json(file_path):
    with open(file_path, 'r', encoding='utf-8') as f:
        return json.load(f)

def create_synthetic_usr(file_path: str, func_name: str, start_line: int) -> str:
    """Create deterministic synthetic USR for unmatchable functions"""
    file_basename = Path(file_path).name
    return f"synthetic://{file_basename}::{func_name}@L{start_line}"

# -------------------------- libclang Analysis --------------------------
class FunctionInfo:
    """Stores precise function information"""
    def __init__(self, cursor):
        if cursor is None:
            # 安全占位
            self.cursor = None
            self.usr = ""
            self.name = ""
            self.qualified_name = ""
            self.location = ""
            self.file_path = ""
            self.line = 0
            self.is_definition = False
            return

        self.cursor = cursor
        # USR
        try:
            self.usr = cursor.get_usr()
        except Exception:
            self.usr = ""

        # 基本名字
        try:
            self.name = cursor.spelling or cursor.displayname or ""
        except Exception:
            self.name = ""

        # 组合出较完整的限定名
        try:
            self.qualified_name = self._get_qualified_name(cursor) or self.name or self.usr
        except Exception:
            self.qualified_name = self.name or self.usr

        # 位置
        try:
            loc = cursor.location
            if loc and loc.file:
                self.file_path = str(loc.file)
                self.line = int(loc.line)
                self.location = f"{loc.file}:{loc.line}:{loc.column}"
            else:
                self.file_path = ""
                self.line = 0
                self.location = ""
        except Exception:
            self.file_path = ""
            self.line = 0
            self.location = ""

        # 是否是定义
        try:
            self.is_definition = bool(cursor.is_definition())
        except Exception:
            self.is_definition = False

    def _get_qualified_name(self, cursor):
        """Get fully qualified name including nesting (namespace/class)"""
        parts = []
        current = cursor
        while current:
            if current.kind in (CursorKind.FUNCTION_DECL, CursorKind.CXX_METHOD,
                                CursorKind.CONSTRUCTOR, CursorKind.DESTRUCTOR):
                if current.spelling:
                    parts.append(current.spelling)
            elif current.kind in (CursorKind.CLASS_DECL, CursorKind.STRUCT_DECL,
                                  CursorKind.NAMESPACE):
                if current.spelling:
                    parts.append(current.spelling)
            current = current.semantic_parent
        return "::".join(reversed(parts)) if parts else (cursor.spelling or "")

    def to_dict(self):
        return {
            "usr": self.usr,
            "name": self.name,
            "qualified_name": self.qualified_name,
            "location": self.location,
            "file_path": self.file_path,
            "line": self.line,
            "is_definition": self.is_definition
        }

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

        # 限制: 仅允许 target_source_file 内的文件作为节点参与链构建
        self.allowed_files: Optional[Set[str]] = (
            set(map(lambda p: str(Path(p).resolve()), allowed_files)) if allowed_files else None
        )

        # 文件名到命令的索引，便于兜底匹配
        try:
            self._cmd_index = {}
            for cmd in self.compile_db.getAllCompileCommands():
                src = Path(cmd.filename)
                self._cmd_index.setdefault(src.name, []).append(cmd)
        except Exception:
            self._cmd_index = {}

    def _normalize_args(self, cmd) -> Tuple[str, List[str]]:
        """
        - 规范化 -I/-isystem 为绝对路径(以 cmd.directory 为基准)
        - 保留 -D/-U/-include 等与解析相关的参数
        - 追加 -I <cmd.directory>
        """
        basedir = Path(cmd.directory)
        src_abs = Path(cmd.filename).resolve()
        raw_args = list(cmd.arguments)[1:]  # 跳过编译器本身
        norm: List[str] = []

        _SRC_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".C", ".m", ".mm", ".s", ".S"}

        it = iter(raw_args)
        while True:
            try:
                a = next(it)
            except StopIteration:
                break

            # 目标/依赖/诊断输出这些剔除
            if a == "-o":
                _ = next(it, None);  continue
            if a in self._DROP_FLAGS:
                continue
            if a in {"-MF", "-MT", "-MQ"}:
                _ = next(it, None);  continue
            if a.startswith(self._DROP_PREFIXES):
                continue

            # 丢掉输入源文件,避免和 parse(path=...) 冲突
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

            # 规范化 -I / -isystem(成对 & 黏连)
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

            # 其它(-D/-U/-include/...)保留
            norm.append(a)

        # 追加基目录，便于解析相对包含
        norm.extend(["-I", str(basedir.resolve())])
        return str(basedir.resolve()), norm

    def _pick_command_for(self, file_path: str):
        """优先绝对路径匹配;不行就按文件名兜底匹配第一条"""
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
        """Analyze a single source file(去源文件参数 + 规范化 include + 二次尝试)"""
        try:
            cmd = self._pick_command_for(file_path)
            if not cmd:
                logger.warning(f"No compilation commands found for {file_path}")
                return

            basedir, args = self._normalize_args(cmd)

            # 尝试 1:按编译数据库参数
            logger.info("[clang attempt #1] " + " ".join(args))
            opts = clang.TranslationUnit.PARSE_DETAILED_PROCESSING_RECORD
            try:
                tu = self.index.parse(file_path, args=args, options=opts)
            except clang.TranslationUnitLoadError:
                tu = None

            # 失败则尝试 2:补通用参数(源文件目录、语言/标准、resource-dir、常见系统 include)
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

            # 打印诊断并遍历
            for d in tu.diagnostics:
                logger.warning(f"[clang] {d.severity} {d.location}: {d.spelling}")

            self._traverse_ast(tu.cursor, file_path)

        except Exception as e:
            logger.error(f"Error analyzing {file_path}: {e}")

    def _traverse_ast(self, cursor, target_file: str):
        # 只保留目标源文件里的定义(不跨头文件)
        if cursor.location.file and str(cursor.location.file) != target_file:
            return

        # 只在"当前节点所在文件 == 目标文件"时才考虑录入
        cur_file = str(cursor.location.file) if cursor.location and cursor.location.file else None
        in_target = (cur_file == target_file)

        # 1) 普通函数/方法/构造/析构
        if cursor.kind in (CursorKind.FUNCTION_DECL, CursorKind.CXX_METHOD,
                        CursorKind.CONSTRUCTOR, CursorKind.DESTRUCTOR):
            # 对 CXX_METHOD 里的 operator*(尤其 lambda 的 operator()),放宽:即使不是 is_definition 也录入
            is_op = (cursor.kind == CursorKind.CXX_METHOD and (cursor.spelling or "").startswith("operator"))
            if in_target and (cursor.is_definition() or is_op):
                func_info = FunctionInfo(cursor)
                self.functions[func_info.usr] = func_info
                self._find_calls_in_function(cursor, func_info.usr)

        # 2) 函数模板:无论 is_definition 与否,都要录入
        elif cursor.kind == CursorKind.FUNCTION_TEMPLATE:
            if in_target:
                func_info = FunctionInfo(cursor)
                self.functions[func_info.usr] = func_info
                # 模板实体本身不去找调用，调用发生在实例化后的函数体上

        for child in cursor.get_children():
            self._traverse_ast(child, target_file)

    def _find_calls_in_function(self, func_cursor, caller_usr: str):
        for descendant in func_cursor.walk_preorder():
            if descendant.kind == CursorKind.CALL_EXPR:
                called = descendant.referenced
                if called and called.kind in (CursorKind.FUNCTION_DECL, CursorKind.CXX_METHOD,
                                              CursorKind.CONSTRUCTOR, CursorKind.DESTRUCTOR):
                    callee_usr = called.get_usr()
                    self.call_graph[caller_usr].add(callee_usr)
                    self.reverse_call_graph[callee_usr].add(caller_usr)

# -------------------------- Parallel helpers --------------------------

def _analyze_file_collect(args):
    """Worker: 构建单文件的函数信息与边"""
    compile_commands_path, allowed_files, target_file = args
    try:
        builder = CallGraphBuilder(compile_commands_path, allowed_files)
        builder.analyze_file(target_file)
        # 序列化
        funcs = {usr: fi.to_dict() for usr, fi in builder.functions.items()}
        edges = [(caller, callee) for caller, cset in builder.call_graph.items() for callee in cset]
        return (funcs, edges)
    except Exception as e:
        logger.error(f"Worker analyze failed for {target_file}: {e}")
        return ({}, [])

# ------------ 带最短深度记忆的 BFS(抽出为独立函数,便于并行 worker 复用) ------------

def _path_resolve(p: Optional[str]) -> Optional[str]:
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
    返回: 由 USR 组成的链表 list[list[str]]，不在此处做字符串格式化。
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

        # 命中 API:收集(BFS 保证按最短深度增长)
        if curr_usr in api_usrs:
            results.append(curr_chain)
            need -= 1
            if need <= 0:
                break

        # 深度限制(边数)
        if (limit_depth is not None and d >= limit_depth) or d >= MAX_CHAIN_DEPTH:
            continue

        for caller_usr in reverse_call_graph.get(curr_usr, ()):  # 上溯 caller
            if caller_usr in curr_chain:
                continue  # 避免环

            # 限制: 仅允许 target_source_file 范围内的 caller
            if not _usr_allowed(caller_usr):
                continue

            new_depth = d + 1
            bd = best_depth.get(caller_usr)
            if bd is not None and new_depth >= bd:
                continue  # 只在更短时扩展

            best_depth[caller_usr] = new_depth
            q.append((caller_usr, [caller_usr] + curr_chain, new_depth))

    # 先只按长度：严格最短优先
    results.sort(key=lambda c: (len(c) - 1,))

    # 若需要截断，做 API 轮转挑选，保证多样性
    if limit_count is not None:
        k = int(limit_count)
        from collections import OrderedDict
        buckets = OrderedDict()  # API -> list[chain]，按出现顺序保留
        for c in results:
            api = c[0]  # 顶端 API 的 USR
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

# --------- API functions & uncovered processing ----------
def load_api_functions(api_json_path, target_files):
    """
    读取 api.json,建立两个索引:
      - by_qualified: "Exiv2::Key::write" / "Exiv2::cmpMetadataByKey" -> [候选...]
      - by_short:     "write" / "cmpMetadataByKey"                    -> [候选...]
    其中每个候选源带 {header, location, decl_loc, full_name}
    """
    data = load_json(api_json_path)
    index = {"by_qualified": {}, "by_short": {}}

    def _push(d, k, v):
        d.setdefault(k, []).append(v)

    for header_path, funcs in (data or {}).items():
        for qual_name, entries in (funcs or {}).items():
            # qual_name 可能是 "Exiv2::Key::write" 或 "Exiv2::cmpMetadataByKey"
            short = qual_name.split("::")[-1]
            for ent in (entries or []):
                c = {
                    "header": header_path,
                    "location": ent.get("loc"),
                    "decl_loc": ent.get("decl_loc"),
                    "full_name": qual_name,   # 原封不动存起来
                    "short_name": short
                }
                _push(index["by_qualified"], qual_name, c)
                _push(index["by_short"], short, c)

    return index


def _parse_loc_point(s: str):
    """'path:line[:col]' -> (abs_path, line);无效返回 (None, None)"""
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
    try:
        return str(Path(a).resolve()) == str(Path(b).resolve())
    except Exception:
        return (a or "") == (b or "")

def match_api_to_usr(api_index, call_graph_builder):
    """
    匹配顺序
      1) 先用 fi.qualified_name 命中 by_qualified:
         - 若候选中存在有效 location,则必须 (file,line) 精确命中其中之一;
         - 若所有候选都无有效 location(如 '<string>'),直接按名认定。
      2) 若 1) 未命中,再用 fi.name 的短名查 by_short,规则同上。
      3) 两步都失败,则该函数不是 API。
    """
    api_usrs = set()
    api_usr_map = {}

    for usr, fi in call_graph_builder.functions.items():
        fi_file, fi_line = fi.file_path, fi.line
        matched = None

        # 1) 全限定名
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
            # 有有效位置但没命中 → 视为不匹配
            if matched is None and valids:
                pass
            elif matched is None and not valids:
                # 候选没有有效位置:按名认定
                matched = cands[0]

        # 2) 短名(qualified 没命中时再试)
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


# ------------ 区间查找 + 二分 ------------
# NEW: 为提升匹配效率, 预构建倒排索引

def _build_function_indices(builder: CallGraphBuilder):
    by_file: Dict[str, List[Tuple[str, FunctionInfo]]] = defaultdict(list)
    by_file_name: Dict[Tuple[str, str], List[Tuple[str, FunctionInfo]]] = defaultdict(list)
    by_file_qualified_suffix: Dict[Tuple[str, str], List[Tuple[str, FunctionInfo]]] = defaultdict(list)
    by_file_operator: Dict[str, List[Tuple[str, FunctionInfo]]] = defaultdict(list)

    for usr, fi in builder.functions.items():
        f = str(Path(fi.file_path).resolve()) if fi.file_path else fi.file_path
        by_file[f].append((usr, fi))
        if fi.name:
            by_file_name[(f, fi.name)].append((usr, fi))
            if fi.name.startswith("operator"):
                by_file_operator[f].append((usr, fi))
        if fi.qualified_name:
            # 只存结尾名, 便于 endswith('::func')
            name = fi.qualified_name.split("::")[-1]
            by_file_qualified_suffix[(f, name)].append((usr, fi))

    return by_file, by_file_name, by_file_qualified_suffix, by_file_operator


# -------------------- BFS worker setup (top-level, picklable) --------------------
# 全局只保存轻量数据，避免传递不可 pickle 的对象
_BFS_REV: Dict[str, Set[str]] = {}
_BFS_FILE_LOOKUP: Dict[str, Optional[str]] = {}
_BFS_ALLOWED: Optional[Set[str]] = None
_BFS_APIS: Set[str] = set()
_BFS_DEPTH: Optional[int] = None
_BFS_MAXCNT: Optional[int] = None

def _init_bfs_worker(rev, file_lookup, allowed, apis, depth, maxcnt):
    global _BFS_REV, _BFS_FILE_LOOKUP, _BFS_ALLOWED, _BFS_APIS, _BFS_DEPTH, _BFS_MAXCNT
    _BFS_REV = rev
    _BFS_FILE_LOOKUP = file_lookup
    _BFS_ALLOWED = allowed
    _BFS_APIS = apis
    _BFS_DEPTH = depth
    _BFS_MAXCNT = maxcnt

def _bfs_worker(func_usr: str):
    chains = bfs_build_call_chains(
        _BFS_REV, _BFS_FILE_LOOKUP, func_usr, _BFS_APIS, _BFS_ALLOWED, _BFS_DEPTH, _BFS_MAXCNT
    )
    # 直接返回 USR 链；格式化交由主进程
    return (func_usr, chains)


# -------------------- 未覆盖函数处理 --------------------

def process_uncovered_functions(uncovered_data, functions_data, call_graph_builder,
                                api_usrs, target_files, args):
    """Process uncovered functions with graceful fallback for unmatchable cases
       优化: 使用倒排索引 + 可选多进程并行 BFS
    """
    results = []
    unmatched_stats = {"lambda": 0, "operator": 0, "other": 0}

    # 允许文件集合(绝对路径)
    allowed_files = set(map(lambda p: str(Path(p).resolve()), target_files or []))

    # 预构建倒排索引, 加速匹配
    by_file, by_file_name, by_file_qualified_suffix, by_file_operator = _build_function_indices(call_graph_builder)

    # --- 为 BFS 并行做准备 ---
    want_parallel = max(1, int(getattr(args, 'jobs', 1))) > 1
    tasks: List[str] = []  # func_usr 列表

    # 为了保持输出顺序与原逻辑一致,记录占位
    pack_list = []  # (file_path, func_name, s, e, uncovered_ranges, func_usr)

    for file_data in uncovered_data:
        file_path = file_data.get("file")
        if file_path not in target_files:
            continue

        # 该文件的函数列表(来自 functions.json)
        file_functions = functions_data.get(file_path, [])

        # 1) 预处理:构建按起始行排序的区间表
        ranges = []     # [(start, end, func_dict)]
        starts = []     # [start,...] 供二分
        for func in file_functions:
            if "line_range" in func and len(func["line_range"]) >= 2:
                s, e = func["line_range"]
                ranges.append((s, e, func))
        ranges.sort(key=lambda x: x[0])
        starts = [s for s, _, _ in ranges]

        def find_func_by_line(line: int):
            """二分定位包含 line 的函数;无则返回 None"""
            i = bisect_right(starts, line) - 1
            if i >= 0:
                s, e, f = ranges[i]
                if s <= line <= e:
                    return f
            return None

        # 2) 汇总每个函数的未覆盖行(用 (name,start,end) 作为 key,避免同名冲突)
        func_uncovered: Dict[Tuple[str, int, int], List[int]] = defaultdict(list)
        for line in file_data.get("uncovered_lines", []):
            f = find_func_by_line(line)
            if f and "line_range" in f and len(f["line_range"]) >= 2:
                s, e = f["line_range"]
                func_uncovered[(f["name"], s, e)].append(line)

        # 3) 处理每个目标函数
        file_abs = str(Path(file_path).resolve())
        for (func_name, s, e), lines in func_uncovered.items():
            # 辅助函数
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

            # ---- 1) lambda:从名字里解析精确 (file,line),命中 operator* 定义 ----
            if func_name.startswith("(lambda at"):
                m = re.search(r"\((.*?):(\d+)(?::\d+)?\)", func_name)
                if m:
                    want_file = _resolve(m.group(1))
                    want_line = int(m.group(2))
                    for usr, fi in by_file_operator.get(want_file, []):
                        if _samefile_loose(fi.file_path, want_file) and fi.line == want_line and fi.name.startswith("operator"):
                            func_usr = usr
                            break

            # ---- 2) 严格命中:同文件(宽松判断)+ 名字相同 + 定义行落在 [s,e] ----
            if not func_usr:
                for usr, fi in by_file_name.get((file_abs, func_name), []):
                    if _samefile_loose(fi.file_path, file_abs) and s <= fi.line <= e:
                        func_usr = usr
                        break

            # ---- 3) qualified 名兜底:结尾于 '::func_name' + 行落在 [s,e] ----
            if not func_usr:
                for usr, fi in by_file_qualified_suffix.get((file_abs, func_name), []):
                    if _samefile_loose(fi.file_path, file_abs) and s <= fi.line <= e:
                        func_usr = usr
                        break

            # ---- 4) operator* 兜底:同文件 + 行在区间内,取离未覆盖行"中位数"最近者 ----
            if not func_usr and func_name.startswith("operator"):
                cands = [(usr, fi) for usr, fi in by_file_operator.get(file_abs, [])
                         if _samefile_loose(fi.file_path, file_abs) and fi.name.startswith("operator") and s <= fi.line <= e]
                if cands:
                    mid = _median(lines)
                    if mid is not None:
                        func_usr = min(cands, key=lambda uf: abs(uf[1].line - mid))[0]

            # ---- 5) 行区间轻微偏差兜底:同文件 + 名字相同,允许 |fi.line - s| <= 5 或取最近 ----
            if not func_usr:
                near = [(usr, fi) for usr, fi in by_file_name.get((file_abs, func_name), []) if _samefile_loose(fi.file_path, file_abs)]
                if near:
                    tight = [(usr, fi) for usr, fi in near if abs(fi.line - s) <= 5]
                    if tight:
                        func_usr = min(tight, key=lambda uf: abs(uf[1].line - s))[0]
                    else:
                        func_usr = min(near, key=lambda uf: abs(uf[1].line - s))[0]

            # ---- Fallback: 无法匹配时创建synthetic USR ----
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

            # 记录待并行的 pack
            pack_list.append((file_path, func_name, s, e, group_consecutive_lines(lines), func_usr))
            if want_parallel:
                tasks.append(func_usr)
            else:
                # 串行直接计算 (返回 USR 链)
                file_lookup = {u: (fi.file_path if isinstance(fi, FunctionInfo) else fi.get('file_path')) for u, fi in call_graph_builder.functions.items()}
                chains_usr = bfs_build_call_chains(
                    call_graph_builder.reverse_call_graph,
                    file_lookup,
                    func_usr,
                    api_usrs,
                    allowed_files,
                    limit_depth=args.depth,
                    limit_count=args.max_chains_per_func
                )

                # USR 链转可读字符串(带精确位置)
                chain_strs = []
                for chain in chains_usr:
                    chain_names = []
                    for usr in chain:
                        fi = call_graph_builder.functions.get(usr)
                        if not fi:
                            continue
                        node_name = (fi.name or fi.qualified_name or usr)
                        node_loc  = (fi.location or f"{fi.file_path}:{fi.line}:0") if fi.file_path else ""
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
                    "qualified_name": call_graph_builder.functions[func_usr].qualified_name,
                    "start_line": s,
                    "end_line": e,
                    "uncovered_lines": group_consecutive_lines(lines),
                    "is_api": is_api,
                    "api_call_chains": {k: v for k, v in depth_buckets.items() if v},
                    "chain_count": len(chain_strs)
                })

    # --- 并行 BFS ---
    if want_parallel and pack_list:
        logger.info(f"Parallel BFS over {len(pack_list)} functions with {args.jobs} workers...")
        file_lookup = {u: (fi.file_path if isinstance(fi, FunctionInfo) else fi.get('file_path')) for u, fi in call_graph_builder.functions.items()}
        with mp.Pool(
            processes=args.jobs,
            initializer=_init_bfs_worker,
            initargs=(
                call_graph_builder.reverse_call_graph,
                file_lookup,
                allowed_files,
                api_usrs,
                args.depth,
                args.max_chains_per_func,
            ),
        ) as pool:
            worker_out = pool.map(_bfs_worker, tasks)

        # 汇总输出
        out_map = {usr: chains_usr for usr, chains_usr in worker_out}
        for (file_path, func_name, s, e, uc_ranges, func_usr) in pack_list:
            chains_usr = out_map.get(func_usr, [])
            # USR 链转可读字符串
            chain_strs = []
            for chain in chains_usr:
                chain_names = []
                for usr in chain:
                    fi = call_graph_builder.functions.get(usr)
                    if not fi:
                        continue
                    node_name = (fi.name or fi.qualified_name or usr)
                    node_loc  = (fi.location or f"{fi.file_path}:{fi.line}:0") if fi.file_path else ""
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
                "qualified_name": call_graph_builder.functions.get(func_usr).qualified_name if func_usr in call_graph_builder.functions else func_name,
                "start_line": s,
                "end_line": e,
                "uncovered_lines": uc_ranges,
                "is_api": is_api,
                "api_call_chains": {k: v for k, v in depth_buckets.items() if v},
                "chain_count": len(chain_strs)
            })

    return results, unmatched_stats


def group_consecutive_lines(line_numbers):
    """Convert line numbers to range strings"""
    if not line_numbers:
        return []
    line_numbers = sorted(line_numbers)
    ranges = []
    start = prev = line_numbers[0]
    for curr in line_numbers[1:]:
        if curr != prev + 1:
            ranges.append(f"{start}-{prev}" if start != prev else str(start))
            start = curr
        prev = curr
    ranges.append(f"{start}-{prev}" if start != prev else str(start))
    return ranges

# -------------------------- Main --------------------------

def get_default_jobs():
    try:
        n = os.cpu_count() or 1
        return max(1, n // 2)
    except Exception:
        return 1

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build precise C/C++ call chains using libclang")
    parser.add_argument("--depth", type=int, default=None,
                        help="Only output chains of specific depth")
    parser.add_argument("--max-chains-per-func", type=int, default=None,
                        help="Maximum chains per function")
    parser.add_argument("--jobs", type=int, default=get_default_jobs(),
                        help="Number of parallel processes (AST & BFS). Default = half of CPU cores; min=1")
    args = parser.parse_args()

    # 规范化并下限
    args.jobs = max(1, int(args.jobs))

    config = load_config("config.toml")

    paths = {
        "uncovered": f"{config['general']['output_dir']}/uncovered.json",
        "func_json": f"{config['general']['output_dir']}/functions.json",
        "api_list": config["inputs"]["api_json"],
        "compile_commands": f"{config['general']['output_dir']}/compile_commands.json",
        "output": f"{config['general']['output_dir']}/api_chains_final_depth_n.json"
    }

    target_source_files = config["file_mappings"]["target_source_file"]
    if isinstance(target_source_files, str):
        target_source_files = [target_source_files]

    # 允许的文件集合(仅在这些文件之间进行跨文件调用链)
    allowed_files_set = set(map(lambda p: str(Path(p).resolve()), target_source_files))

    try:
        logger.info("Loading data files...")
        uncovered_data = load_json(paths["uncovered"])
        functions_data = load_json(paths["func_json"])
        api_functions = load_api_functions(paths["api_list"], target_source_files)

        logger.info("Building call graph with libclang (parallel AST)...")

        # --- 并行 AST ---
        if args.jobs > 1:
            with mp.Pool(processes=args.jobs) as pool:
                job_args = [(paths["compile_commands"], allowed_files_set, tf) for tf in target_source_files]
                parts = pool.map(_analyze_file_collect, job_args)
            # 合并
            merged_functions: Dict[str, FunctionInfo] = {}
            merged_call_graph: Dict[str, Set[str]] = defaultdict(set)
            merged_reverse_graph: Dict[str, Set[str]] = defaultdict(set)

            def _merge_fi(dst: Dict[str, FunctionInfo], fi_dict: Dict[str, dict]):
                for usr, d in fi_dict.items():
                    # 第一次或择优保留(优先 is_definition / 非空路径)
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

            for funcs_part, edges_part in parts:
                _merge_fi(merged_functions, funcs_part)
                for caller, callee in edges_part:
                    merged_call_graph[caller].add(callee)
                    merged_reverse_graph[callee].add(caller)

            # 构造一个 builder 容器以复用后续逻辑
            builder = CallGraphBuilder(paths["compile_commands"], allowed_files_set)
            builder.functions = merged_functions
            builder.call_graph = merged_call_graph
            builder.reverse_call_graph = merged_reverse_graph
        else:
            # 串行与原逻辑一致
            builder = CallGraphBuilder(paths["compile_commands"], allowed_files_set)
            for target_file in target_source_files:
                logger.info(f"Analyzing {target_file}...")
                builder.analyze_file(target_file)

        logger.info(f"Found {len(builder.functions)} functions")
        logger.info(f"Built call graph with {sum(len(v) for v in builder.call_graph.values())} edges")

        # Match APIs to USRs
        api_usrs, api_usr_map = match_api_to_usr(api_functions, builder)
        logger.info(f"Identified {len(api_usrs)} API functions")

        # Process uncovered functions (含可选并行 BFS)
        logger.info("Processing uncovered functions and building call chains...")
        results, unmatched_stats = process_uncovered_functions(
            uncovered_data, functions_data, builder,
            api_usrs, target_source_files, args
        )

        total_chain_count = sum(r.get("chain_count", 0) for r in results)
        logger.info(f"[summary] total chains: {total_chain_count}")

        # 打印统计信息到日志
        total_unmatched = sum(unmatched_stats.values())
        if total_unmatched > 0:
            logger.info(f"\n{'='*60}")
            logger.info("Known Limitations Summary")
            logger.info(f"{'='*60}")
            logger.info(f"Functions with synthetic entries (call chains unavailable):")
            logger.info(f"  Lambda functions:     {unmatched_stats['lambda']}")
            logger.info(f"  Operator overloads:   {unmatched_stats['operator']}")
            logger.info(f"  Other:                {unmatched_stats['other']}")
            if len(results) > 0:
                logger.info(f"  Total:                {total_unmatched}")
                logger.info(f"  Impact:               ~{100*total_unmatched/len(results):.1f}% of processed functions")
            logger.info(f"{'='*60}\n")

        output = {
            "functions": {usr: info.to_dict() for usr, info in builder.functions.items()},
            "api_functions": api_usr_map,
            "call_chains": results,
            "total_chain_count": total_chain_count
        }

        with open(paths["output"], 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)

        logger.info(f"Results saved to {paths['output']}")
        logger.info("Done!")

    except Exception as e:
        logger.error(f"Error during execution: {str(e)}", exc_info=True)
        raise
