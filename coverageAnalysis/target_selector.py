"""Select one reachable uncovered line by intraprocedural CFG dominance.

The CFG covers structured C/C++ control flow. Functions with constructs whose
edges cannot be modeled conservatively (switch/goto/try) are excluded.
"""

from collections import defaultdict
from pathlib import Path


class UnsupportedCFG(Exception):
    pass


def _parser_for(path: str):
    from tree_sitter import Language, Parser
    if Path(path).suffix.lower() == ".c":
        import tree_sitter_c as grammar
    else:
        import tree_sitter_cpp as grammar
    return Parser(Language(grammar.language()))


def _walk(node):
    yield node
    for child in node.named_children:
        yield from _walk(child)


def _range_lines(text):
    for item in text:
        start, _, end = str(item).partition("-")
        yield from range(int(start), int(end or start) + 1)


class CFG:
    CONTROL_NODES = {
        "if_statement", "while_statement", "for_statement",
        "do_statement", "for_range_loop",
    }

    def __init__(self):
        self.lines = {}
        self.kinds = {}
        self.edges = defaultdict(set)
        self._next = 0

    def add(self, node, successors=()):
        index = self._next
        self._next += 1
        self.lines[index] = (node.start_point.row + 1, node.end_point.row + 1)
        self.kinds[index] = node.type
        self.edges[index].update(s for s in successors if s is not None)
        return index

    def build(self, node, after=None, break_to=None, continue_to=None):
        kind = node.type
        if kind == "else_clause":
            return self.build(node.named_children[-1], after, break_to, continue_to)
        if kind == "compound_statement":
            entry = after
            for child in reversed(node.named_children):
                if child.type == "comment":
                    continue
                entry = self.build(child, entry, break_to, continue_to)
            return entry
        if kind in {"goto_statement", "labeled_statement", "switch_statement",
                    "case_statement", "try_statement", "catch_clause",
                    "throw_statement", "co_return_statement", "preproc_if",
                    "preproc_ifdef", "preproc_ifndef"}:
            raise UnsupportedCFG(kind)
        if kind == "if_statement":
            cond = self.add(node)
            consequence = node.child_by_field_name("consequence")
            alternative = node.child_by_field_name("alternative")
            if consequence is None:
                raise UnsupportedCFG("if without consequence")
            self.edges[cond].add(self.build(consequence, after, break_to, continue_to))
            self.edges[cond].add(self.build(alternative, after, break_to, continue_to)
                                 if alternative is not None else after)
            self.edges[cond].discard(None)
            return cond
        if kind in {"while_statement", "for_statement", "do_statement", "for_range_loop"}:
            cond = self.add(node)
            body = node.child_by_field_name("body")
            if body is None:
                raise UnsupportedCFG("loop without body")
            self.edges[cond].add(self.build(body, cond, after, cond))
            if after is not None:
                self.edges[cond].add(after)
            return cond
        if kind == "return_statement":
            return self.add(node)
        if kind == "break_statement":
            if break_to is None:
                raise UnsupportedCFG("break outside modeled loop")
            return self.add(node, (break_to,))
        if kind == "continue_statement":
            if continue_to is None:
                raise UnsupportedCFG("continue outside modeled loop")
            return self.add(node, (continue_to,))
        return self.add(node, (after,))

    def dominators(self, entry):
        reachable = {entry}
        pending = [entry]
        while pending:
            for dest in self.edges[pending.pop()]:
                if dest not in reachable:
                    reachable.add(dest)
                    pending.append(dest)
        predecessors = defaultdict(set)
        for source in reachable:
            for dest in self.edges[source] & reachable:
                predecessors[dest].add(source)
        dom = {node: ({node} if node == entry else set(reachable)) for node in reachable}
        changed = True
        while changed:
            changed = False
            for node in reachable - {entry}:
                pred = predecessors[node]
                new = {node} | set.intersection(*(dom[p] for p in pred)) if pred else {node}
                if new != dom[node]:
                    dom[node] = new
                    changed = True
        return dom

    def node_for_line(self, line, reachable):
        choices = [n for n in reachable if self.lines[n][0] <= line <= self.lines[n][1]]
        if not choices:
            return None
        return min(choices, key=lambda n: (self.lines[n][1] - self.lines[n][0], n))

    def control_node_for_line(self, line, reachable):
        # Only select a source line that is itself a modeled control
        # predicate. Declarations, assignments, calls, and unconditional
        # initializers (for example `newbuffer = NULL` at cJSON.c:460) are
        # not actionable seed/harness constraints and must not become
        # adaptive targets merely because their line mapping is uncovered.
        choices = [n for n in reachable
                   if self.kinds[n] in self.CONTROL_NODES
                   and self.lines[n][0] == line]
        if not choices:
            return None
        return min(choices, key=lambda n: (self.lines[n][1] - self.lines[n][0], n))


def select_highest_impact_line(results, include_guarded_blocks=False):
    """Return (result index, line, dominated-uncovered-node count), or raise.

    Only functions with an API chain are considered reachable from a harness.
    By default only uncovered control-predicate lines are actionable targets.
    include_guarded_blocks also accepts uncovered statements dominated by a
    predicate, including when that predicate was evaluated by existing inputs.
    The returned line is always uncovered, so artifact validation can require
    actual execution of the previously unvisited block. Within a function, unsupported
    CFG constructs cause that function to be skipped rather than assigning a
    misleading dominance score.
    """
    file_trees = {}
    ranked = []
    for index, result in enumerate(results):
        if not result.get("chain_count") and not result.get("is_api"):
            continue
        path = result["file"]
        if path not in file_trees:
            source = Path(path).read_bytes()
            file_trees[path] = _parser_for(path).parse(source).root_node
        start, end = result["start_line"], result["end_line"]
        functions = [node for node in _walk(file_trees[path])
                     if node.type == "function_definition"
                     and node.start_point.row + 1 <= start
                     and node.end_point.row + 1 >= end]
        if not functions:
            continue
        function = min(functions, key=lambda n: n.end_byte - n.start_byte)
        if function.has_error or any(node.type in {
                "switch_statement", "goto_statement", "labeled_statement",
                "try_statement", "throw_statement", "conditional_expression",
                "lambda_expression", "preproc_if", "preproc_ifdef", "preproc_ifndef"
        } for node in _walk(function)):
            continue
        body = function.child_by_field_name("body")
        if body is None:
            continue
        cfg = CFG()
        try:
            entry = cfg.build(body)
        except UnsupportedCFG:
            continue
        if entry is None:
            continue
        dom = cfg.dominators(entry)
        uncovered = list(_range_lines(result.get("uncovered_lines", [])))
        mapped = {line: cfg.node_for_line(line, dom) for line in uncovered}
        for line in uncovered:
            node = cfg.control_node_for_line(line, dom)
            if node is None and include_guarded_blocks:
                candidate = mapped[line]
                if candidate is not None and cfg.kinds[candidate] not in cfg.CONTROL_NODES:
                    if any(cfg.kinds[ancestor] in cfg.CONTROL_NODES
                           for ancestor in dom[candidate] - {candidate}):
                        node = candidate
            if node is None:
                continue
            impact = len({other for other in mapped.values()
                          if other is not None and node in dom[other]})
            ranked.append((impact, -line, -index, index, line))
    if not ranked:
        raise ValueError("No reachable uncovered line with a supported CFG and API chain")
    impact, _, _, index, line = max(ranked)
    return index, line, impact
