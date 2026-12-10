"""Source-backed public API call chains for an adaptive library campaign.

This is a call graph, not an inference of semantic API state preconditions.
Only direct calls resolved by libclang are followed; unresolved indirect calls
are counted in the index so callers can report that limitation.
"""

import hashlib
import subprocess
from collections import defaultdict, deque
from pathlib import Path


def qualified_name(cursor):
    names = []
    while cursor is not None and cursor.kind.name != 'TRANSLATION_UNIT':
        if cursor.spelling:
            names.append(cursor.spelling)
        cursor = cursor.semantic_parent
    return '::'.join(reversed(names))


def clang_arguments(source_dir):
    resource = subprocess.check_output(
        ['clang++', '-print-resource-dir'], text=True, timeout=15).strip()
    return ['-std=c++11', '-I' + str(source_dir), '-resource-dir=' + resource]


def walk(cursor):
    yield cursor
    for child in cursor.get_children():
        yield from walk(child)


def parse(path, args):
    from clang.cindex import Index, Diagnostic
    unit = Index.create().parse(str(path), args=args)
    errors = [str(d) for d in unit.diagnostics if d.severity >= Diagnostic.Error]
    if errors:
        raise RuntimeError('Cannot build trustworthy call graph:\n' + '\n'.join(errors[:12]))
    return unit


def build_index(source_dir):
    from clang.cindex import AccessSpecifier
    source_dir = Path(source_dir).resolve()
    source = source_dir / 'pugixml.cpp'
    header = source_dir / 'pugixml.hpp'
    allowed = {str(source), str(header)}
    args = clang_arguments(source_dir)
    unit = parse(source, args)
    functions = {}
    cursors = {}
    kinds = {'FUNCTION_DECL', 'CXX_METHOD', 'CONSTRUCTOR', 'DESTRUCTOR',
             'CONVERSION_FUNCTION', 'FUNCTION_TEMPLATE'}

    def visit(cursor):
        location = cursor.location
        local = location.file and str(Path(location.file.name).resolve()) in allowed
        if cursor.kind.name in kinds and local and cursor.is_definition():
            usr = cursor.get_usr()
            if not usr:
                return
            declaration = cursor.canonical
            declared_file = declaration.location.file
            public = (declared_file is not None
                      and Path(declared_file.name).resolve() == header
                      and declaration.access_specifier != AccessSpecifier.PRIVATE
                      and declaration.access_specifier != AccessSpecifier.PROTECTED
                      and qualified_name(cursor).startswith('pugi::')
                      and '::impl::' not in qualified_name(cursor))
            file = str(Path(location.file.name).resolve())
            start, end = cursor.extent.start.line, cursor.extent.end.line
            lines = Path(file).read_text().splitlines()
            functions[usr] = {
                'usr': usr, 'function': qualified_name(cursor), 'file': file,
                'start_line': start, 'end_line': end,
                'definition': cursor.displayname, 'is_api': public,
                'source_code': '\n'.join(f'{n}: {lines[n-1]}' for n in range(start, end+1)),
                'calls': [],
            }
            cursors[usr] = cursor
            return  # Calls inside this function are collected separately.
        if cursor.kind.name == 'TRANSLATION_UNIT' or local:
            for child in cursor.get_children():
                visit(child)

    visit(unit.cursor)
    by_location = {(f['file'], f['start_line'], cursors[u].spelling): u
                   for u, f in functions.items()}
    unresolved = 0
    for usr, cursor in cursors.items():
        calls = set()
        for node in walk(cursor):
            if node.kind.name != 'CALL_EXPR':
                continue
            ref = node.referenced
            if ref is None:
                unresolved += 1
                continue
            target = ref.get_usr()
            if target not in functions:
                definition = ref.get_definition()
                if definition is not None and definition.location.file:
                    key = (str(Path(definition.location.file.name).resolve()),
                           definition.extent.start.line, definition.spelling)
                    target = by_location.get(key)
            if target in functions:
                calls.add(target)
            elif ref.location.file and str(Path(ref.location.file.name).resolve()) in allowed:
                unresolved += 1
        functions[usr]['calls'] = sorted(calls)
    digest = hashlib.sha256(source.read_bytes() + header.read_bytes()).hexdigest()
    return {'schema_version': 1, 'source_sha256': digest,
            'source_files': sorted(allowed), 'functions': functions,
            'unresolved_library_calls': unresolved}


def harness_capabilities(driver, source_dir, index):
    unit = parse(Path(driver), clang_arguments(source_dir))
    public = {u: f['function'] for u, f in index['functions'].items() if f['is_api']}
    # Canonical USRs preserve overload identity across translation units.
    found = set()
    for node in walk(unit.cursor):
        if (node.kind.name == 'CALL_EXPR' and node.location.file
                and Path(node.location.file.name).resolve() == Path(driver).resolve()
                and node.referenced is not None):
            usr = node.referenced.get_usr()
            if usr in public:
                found.add(public[usr])
    return sorted(found)


def api_chains(index, target, preferred=(), limit=3):
    functions = index['functions']
    reverse = defaultdict(set)
    for caller, entry in functions.items():
        for callee in entry['calls']:
            reverse[callee].add(caller)
    preferred = set(preferred)
    # Two searches ensure a short inactive API does not hide an existing
    # harness route. The second search can add alternative API capabilities.
    result = []
    for only_preferred in (True, False):
        pending = deque([[target]])
        seen = {target}
        while pending and len(result) < limit:
            path = pending.popleft()
            current = path[0]
            entry = functions[current]
            if entry['is_api'] and (not only_preferred or entry['function'] in preferred):
                if path not in result:
                    result.append(path)
                if not only_preferred:
                    continue
            for caller in sorted(reverse[current]):
                if caller not in seen:
                    seen.add(caller)
                    pending.append([caller] + path)
    return result
