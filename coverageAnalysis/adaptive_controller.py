#!/usr/bin/env python3
"""Adaptive fuzzing controller following ProteusFuzz Algorithm 1.

The project supplies commands that start fuzzing, refresh LCOV, and collect a
runtime trace. This module owns the fuzzing process and the remaining wall-time
budget, diagnoses one target per plateau, and dispatches one remediation.
"""

import argparse
import atexit
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path

from adaptive_trigger import PlateauDetector
from adaptive_validation import (
    FileValidationError, check_file, check_json, check_output, check_coverage,
    check_pipeline_outputs, generation_config_path, validate_generation_inputs,
    validate_inputs,
)


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def path_of(config, name, required=True):
    value = config.get(name)
    if not value:
        if required:
            raise ValueError(f"Missing config field: {name}")
        return None
    path = Path(value).expanduser()
    return path if path.is_absolute() else config["_config_dir"] / path


def format_command(command, **paths):
    return command.format_map({key: shlex.quote(str(value)) for key, value in paths.items()})


def run_command(command, cwd, env, timeout=1800, **paths):
    if not command:
        return None
    rendered = format_command(command, **paths)
    result = subprocess.run(rendered, shell=True, cwd=cwd, env=env,
                            text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"Command failed ({result.returncode}): {rendered}\n"
                           + result.stdout[-3000:])
    return result.stdout


def parse_json_response(content):
    if isinstance(content, list):
        content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
    if not isinstance(content, str):
        raise ValueError("LLM response has no text")
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", content):
        try:
            result, _ = decoder.raw_decode(content[match.start():])
            if isinstance(result, dict):
                return result
        except json.JSONDecodeError:
            pass
    raise ValueError("LLM response contains no JSON object")


def ask_llm(config, payload):
    key = os.environ.get("PROTEUS_LLM_API_KEY")
    if not key:
        raise RuntimeError("Set PROTEUS_LLM_API_KEY in the process environment")
    api_url = os.environ.get("PROTEUS_LLM_API_URL", config.get("api_url", ""))
    if not api_url:
        raise ValueError("Set api_url in config or PROTEUS_LLM_API_URL")
    api_url = api_url.rstrip("/")
    if not api_url.endswith("/chat/completions"):
        api_url += "/chat/completions" if api_url.endswith("/v1") else "/v1/chat/completions"
    model = os.environ.get("PROTEUS_DIAGNOSTIC_MODEL", config.get("diagnostic_model", "claude-opus-4-7"))
    body = json.dumps({"model": model, "messages": [
        {"role": "system", "content": "You diagnose C/C++ fuzzing blockers. Return only one JSON object. Ground every conclusion in the supplied source, harness, trace and knowledge base. If evidence is insufficient, choose continue."},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}],
        "temperature": 0.1, "max_tokens": 2500}).encode()
    request = urllib.request.Request(api_url, data=body, headers={
        "Authorization": "Bearer " + key,
        "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            reply = json.load(response)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"LLM HTTP error {exc.code}: {exc.read(500).decode(errors='replace')}") from exc
    return parse_json_response(reply["choices"][0]["message"]["content"])


def select_target(config):
    selected = read_json(path_of(config, "selected_target_json")).get("selected_target")
    if not isinstance(selected, dict):
        raise RuntimeError("Pipeline did not emit selected_target; enable dominator mode")
    blocks = read_json(path_of(config, "knowledge_json"))
    if not isinstance(blocks, list):
        raise ValueError("knowledge_json must be a list of target blocks")
    for index, block in enumerate(blocks):
        if (block.get("file") == selected.get("file") and
                block.get("function") == selected.get("function") and
                str(selected.get("line")) in {str(x) for x in block.get("uncovered_lines", [])}):
            return selected, block, index
    raise RuntimeError("Selected target is missing from the enriched knowledge base")


def flatten_chains(block):
    chains = block.get("api_call_chains", [])
    if isinstance(chains, dict):
        return [chain for group in chains.values() for chain in group]
    return list(chains)


def mdg_from_api_chains(block):
    """Build a conservative MDG fragment from source-backed API chains."""
    nodes = {"__entry__": {"producer_api": None, "kind": "entry"}}
    edges = []
    for chain_index, chain in enumerate(flatten_chains(block)):
        if not isinstance(chain, str):
            continue
        parts = [part.strip() for part in re.split(r"\s*->\s*", chain) if part.strip()]
        previous = "__entry__"
        for api_index, api in enumerate(parts):
            state_id = f"__api_chain_{chain_index}_{api_index}"
            nodes[state_id] = {"producer_api": api, "api": api,
                               "kind": "static_api_chain", "chain_index": chain_index}
            edges.append({"from": previous, "to": state_id})
            previous = state_id
    return {"nodes": nodes, "edges": edges, "source": "static_api_chains"}


def merge_mdgs(base, supplement):
    """Merge MDG nodes and edges without overwriting hand-authored states."""
    base_nodes = base.get("nodes", {})
    if isinstance(base_nodes, list):
        base_nodes = {node["id"]: node for node in base_nodes}
    merged = {"nodes": dict(base_nodes), "edges": list(base.get("edges", []))}
    for state_id, node in supplement.get("nodes", {}).items():
        merged["nodes"].setdefault(state_id, node)
    existing_edges = {(edge.get("from"), edge.get("to")) for edge in merged["edges"]}
    for edge in supplement.get("edges", []):
        key = (edge.get("from"), edge.get("to"))
        if key not in existing_edges:
            merged["edges"].append(edge)
            existing_edges.add(key)
    merged["source"] = "file+static_api_chains"
    return merged


def chain_head(chain):
    return re.split(r"\s*\(|\s*->", chain, maxsplit=1)[0].strip()


def prefilter_target(block, trace, harness):
    chains = flatten_chains(block)
    if not chains:
        return "No API call chain reaches the target"
    called = trace.get("called_apis")
    if not isinstance(called, list) or not called:
        return "Runtime trace lacks observed called_apis"
    if not isinstance(trace.get("observed_values"), dict):
        return "Runtime trace lacks observed variable/input values"
    if not harness.strip():
        return "Active harness is empty"
    return None


def diagnostic_prompt(target, block, trace, harness, knowledge, mdg, mdg_mode="file"):
    state_ids = list(mdg.get("nodes", {})) if isinstance(mdg.get("nodes", {}), dict) else [
        node["id"] for node in mdg.get("nodes", [])]
    state_instruction = (
        "MDG is disabled. Do not require a semantic MDG state ID; for a harness "
        "decision, missing_state may name the missing source API/function or a "
        "short evidence label, and source api_call_chains determine the chain."
        if mdg_mode == "off" else
        "MDG is enabled. missing_state MUST be exactly one state ID from "
        "available_state_ids that supplies it, not a description."
    )
    return {
        "task": "Apply Algorithm 1 to exactly this uncovered line. Classify the blocker, not the remedy payload. If a changed input byte/format can satisfy the branch, decision MUST be seed and constraints MUST list the needed conditions. API absence from runtime_trace.called_apis alone does not prove a harness gap: inspect the active harness, source call chains and runtime_trace.harness_api_capabilities when available; input conditions may have prevented the API from being called. Choose harness only when evidence establishes a missing API capability or API-created state. " + state_instruction + " For a harness decision with MDG disabled, chain_api_any MUST be a nonempty list containing the exact source API entry of a matching api_call_chains chain; do not choose an unrelated API. API-entry capability nodes describe API availability only; they do not establish semantic initialization preconditions. Choose continue if neither blocker is supported by evidence. Return JSON keys decision (seed|harness|continue), reason_trace (list of observed facts and deductions), constraints (list), missing_state (string), chain_api_any (list), evidence (list). Do not generate seed bytes or a full harness in this response; that restriction does not prevent choosing seed or harness.",
        "target": target,
        "target_block": block,
        "runtime_trace": trace,
        "active_harness": harness[:20000],
        "knowledge_base": knowledge,
        "available_state_ids": state_ids,
    }


def forced_harness_diagnosis(config, target, trace):
    """Apply configured reachability rules before asking the LLM."""
    called = set(trace.get("called_apis", []))
    for rule in config.get("reachability_rules", []):
        if rule.get("function") != target.get("function"):
            continue
        line = int(target.get("line", 0))
        if not (int(rule.get("line_min", 0)) <= line <= int(rule.get("line_max", 2**31 - 1))):
            continue
        required_any = set(rule.get("required_api_any", []))
        blocking_all = set(rule.get("blocking_api_all", []))
        if called.intersection(required_any) or not blocking_all.issubset(called):
            continue
        return {
            "decision": "harness",
            "reason_trace": [
                "Configured reachability rule matched the target.",
                "The blocking API capability is present in the current trace.",
                "The required alternative capability is absent from the current trace.",
                "Seed bytes cannot change this API-level reachability condition."
            ],
            "constraints": [],
            "missing_state": rule["missing_state"],
            "required_apis": sorted(required_any),
            "chain_api_any": list(rule.get("chain_api_any", required_any)),
            "evidence": sorted(called),
            "forced_reason": rule.get("reason", "configured_harness_reachability_rule"),
        }
    return None


def chain_api_names(chain):
    """Return exact API/function names from one source call-chain string."""
    return [chain_head(part) for part in re.split(r"\s*->\s*", chain) if part.strip()]


def select_chain_index(block, desired_apis, entry_only=False):
    """Select an exact source call-chain; never silently fall back to chain 0."""
    desired = {chain_head(str(api)) for api in (desired_apis or []) if str(api).strip()}
    chains = flatten_chains(block)
    if not desired:
        raise ValueError("Harness diagnosis must provide chain_api_any")
    for index, chain in enumerate(chains):
        names = chain_api_names(chain)
        candidates = names[:1] if entry_only else names
        if desired.intersection(candidates):
            return index
    scope = "public entry API(s)" if entry_only else "API(s)"
    raise ValueError(
        "No source call chain matches requested " + scope + ": "
        + ", ".join(sorted(desired))
    )


def driver_fingerprint(path):
    """Fingerprint the active harness so baselines survive continuation only."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def validate_diagnosis(data, state_ids=None, trace=None, target=None, block=None, config=None):
    decision = data.get("decision")
    if decision not in {"seed", "harness", "continue"}:
        raise ValueError(f"Invalid diagnostic decision: {decision!r}")
    if not isinstance(data.get("reason_trace"), list) or not data["reason_trace"]:
        raise ValueError("Diagnosis needs a nonempty reason_trace")
    if decision == "seed" and (not isinstance(data.get("constraints"), list)
                               or not data["constraints"]):
        raise ValueError("Seed decision needs nonempty constraints")
    if decision == "seed" and trace is not None and block is not None:
        called = set(trace.get("called_apis", []))
        chain_heads = {chain_head(chain) for chain in flatten_chains(block)}
        # Static, source-backed harness capabilities also count: an API may be
        # present but guarded by an input condition not satisfied by the corpus.
        available = called | set(trace.get("harness_api_capabilities", []))
        if ("harness_api_capabilities" in trace and chain_heads
                and not chain_heads.intersection(available)):
            raise ValueError(
                "Seed diagnosis contradicts runtime reachability: no target "
                "call-chain API is observed; harness capability is required"
            )
        if config is not None and target is not None:
            forced = forced_harness_diagnosis(config, target, trace)
            if forced is not None:
                raise ValueError(
                    "Seed diagnosis contradicts a configured harness reachability rule"
                )
    if decision == "harness" and not data.get("missing_state"):
        raise ValueError("Harness decision needs missing_state")
    if decision == "harness" and state_ids is not None and data["missing_state"] not in state_ids:
        raise ValueError(f"missing_state must be an MDG state ID from {state_ids}")
    if decision == "harness" and (config is None or config.get("mdg_mode", "off") == "off"):
        chain_api_any = data.get("chain_api_any")
        if not isinstance(chain_api_any, list) or not chain_api_any:
            raise ValueError("MDG-off harness diagnosis needs nonempty chain_api_any")
        if block is not None:
            select_chain_index(block, chain_api_any, entry_only=True)
    if decision == "continue" and re.search(
            r"(?:should be seed|seed[- ]satisfiable|data constraint satisfiable|decision.*seed)",
            " ".join(map(str, data["reason_trace"])), re.I):
        raise ValueError("Continue decision contradicts the stated seed diagnosis")
    return data


def query_mdg(graph, missing_state, current_states):
    """Find a shortest producer-API path from known states to missing_state."""
    nodes = graph.get("nodes", {})
    if isinstance(nodes, list):
        nodes = {node["id"]: node for node in nodes}
    edges = graph.get("edges", [])
    adjacency = {}
    for edge in edges:
        adjacency.setdefault(edge["from"], []).append(edge["to"])
    starts = set(current_states) | {"__entry__"}
    queue = deque((state, []) for state in starts)
    seen = set(starts)
    while queue:
        state, route = queue.popleft()
        if state == missing_state:
            apis = [nodes[item].get("producer_api") for item in route]
            if not all(apis):
                raise ValueError("MDG path has a state without producer_api")
            return apis
        for next_state in adjacency.get(state, []):
            if next_state not in seen:
                seen.add(next_state)
                queue.append((next_state, route + [next_state]))
    raise ValueError(f"MDG has no path to missing state {missing_state!r}")


def generation_environment(config, diagnosis_path):
    env = os.environ.copy()
    env["PROTEUS_REASON_TRACE_PATH"] = str(diagnosis_path)
    # Generators may run from the library-owned work directory; keep their
    # TOML configuration anchored to the coverageAnalysis source directory.
    env["CONFIG_FILE"] = str(generation_config_path(config))
    env["PROTEUS_LLM_API_URL"] = env.get("PROTEUS_LLM_API_URL", config.get("api_url", ""))
    env["PROTEUS_LLM_MODEL"] = env.get("PROTEUS_LLM_MODEL", config.get("generation_model", "grok-4"))
    return env


def run_generator(config, decision, target, block_index, diagnosis_path):
    script_dir = Path(__file__).resolve().parent
    validate_generation_inputs(config, "generation")
    check_json(path_of(config, "knowledge_json"), "generation", "knowledge_json", list)
    diagnosis = check_json(diagnosis_path, "generation", "diagnosis_json", dict)
    chain_index = int(diagnosis.get("chain_index", 0))
    if decision == "seed":
        argv = [sys.executable, str(script_dir / "generate_seed_main.py"),
                str(target["line"]), str(path_of(config, "knowledge_json")),
                str(chain_index), str(target["file"]), str(block_index)]
    else:
        argv = [sys.executable, str(script_dir / "generate_harness_main.py"),
                str(target["line"]), str(path_of(config, "knowledge_json")),
                str(chain_index), str(target["file"])]
    result = subprocess.run(argv, cwd=path_of(config, "generation_workdir"),
                            env=generation_environment(config, diagnosis_path),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=int(config.get("generation_timeout_seconds", 1800)))
    if result.returncode:
        raise RuntimeError(f"{decision} generation failed:\n{result.stdout[-4000:]}")
    for line in reversed(result.stdout.splitlines()):
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and item.get("status") == "success":
            field = "seed_path" if decision == "seed" else "driver_path"
            artifact = Path(item[field])
            if not artifact.is_absolute():
                artifact = path_of(config, "generation_workdir") / artifact
            check_file(artifact, "generation", field, nonempty=(decision != "seed"))
            return artifact, item
    raise RuntimeError(f"{decision} generator produced no success record:\n{result.stdout[-3000:]}")


class HarnessRegression(RuntimeError):
    """Raised when a generated harness loses an API capability of the active one."""


def check_harness_capabilities(config, artifact, baseline_trace, env):
    """Reject a candidate harness if it drops APIs observed in the active harness."""
    baseline_path = path_of(config, "capability_baseline_json", required=False)
    if baseline_path is None:
        baseline_path = path_of(config, "journal_jsonl").with_name("capability_baseline.json")
    active_path = path_of(config, "active_harness")
    fingerprint = driver_fingerprint(active_path)
    stored = read_json(baseline_path) if baseline_path.is_file() else {}
    if stored.get("driver_fingerprint") == fingerprint:
        required = set(stored.get("required_apis", []))
        required.update(baseline_trace.get("called_apis", []))
        baseline_source = "continued_active_harness"
    else:
        required = set(baseline_trace.get("called_apis", []))
        baseline_source = "new_active_harness"
    write_json(baseline_path, {
        "required_apis": sorted(required),
        "driver_fingerprint": fingerprint,
        "source": baseline_source,
    })
    if not required:
        return {"required_apis": [], "candidate_apis": []}
    trace_command = config.get("trace_command")
    if not trace_command:
        raise HarnessRegression("trace_command is required for harness capability checks")
    handle = tempfile.NamedTemporaryFile(prefix="adaptive-candidate-trace-", suffix=".json",
                                          delete=False)
    candidate_trace_path = Path(handle.name)
    handle.close()
    try:
        candidate_env = dict(env)
        candidate_env["PROTEUS_TRACE_DRIVER"] = str(artifact)
        run_command(trace_command, config["_config_dir"], candidate_env,
                    trace=candidate_trace_path,
                    timeout=int(config.get("trace_timeout_seconds", 300)))
        candidate_trace = check_json(candidate_trace_path, "harness capability trace", "candidate trace", dict)
        observed = set(candidate_trace.get("called_apis", []))
        missing = sorted(required - observed)
        if missing:
            raise HarnessRegression(
                "candidate harness regresses previously observed APIs: "
                + ", ".join(missing)
            )
        return {"required_apis": sorted(required), "candidate_apis": sorted(observed)}
    finally:
        candidate_trace_path.unlink(missing_ok=True)


def check_harness_coverage(config, artifact, target, env):
    """Compare old/new drivers on one fixed corpus before replacing active code."""
    if config.get("harness_coverage_check", True) is False:
        return {"checked": False}
    command = config.get("coverage_refresh_command")
    if not command:
        raise HarnessRegression("coverage_refresh_command is required for coverage preservation")
    active = path_of(config, "active_harness")
    seed_root = path_of(config, "seed_queue_dir")
    directories = [seed_root]
    for item in config.get("harness_coverage_seed_dirs", []):
        item = Path(item)
        directories.append(item if item.is_absolute() else config["_config_dir"] / item)
    # The current campaign layout keeps AFL queues beside its LCOV report.
    afl_root = path_of(config, "coverage_lcov").parent / "afl-out"
    if afl_root.is_dir():
        directories.extend(afl_root.glob("*/queue"))
    seeds = sorted({p.resolve() for directory in directories if directory.is_dir()
                    for p in directory.rglob("*")
                    if p.is_file() and not any(part.startswith(".") for part in p.relative_to(directory).parts)})
    if not seeds:
        raise HarnessRegression("coverage preservation requires a non-empty corpus")
    roots = [Path(p).resolve() for p in config.get("harness_coverage_source_roots", [])]
    if not roots:
        roots = [Path(target["file"]).resolve().parent]
    def covered(report):
        source = None
        result = set()
        for line in report.read_text(errors="replace").splitlines():
            if line.startswith("SF:"):
                source = Path(line[3:]).resolve()
            elif line.startswith("DA:") and source is not None:
                number, hits, *_ = line[3:].split(",")
                if int(hits) > 0 and any(source == root or root in source.parents for root in roots):
                    result.add((str(source), int(number)))
        return result
    with tempfile.TemporaryDirectory(prefix="adaptive-coverage-check-") as name:
        work = Path(name)
        seed_list = work / "seeds.list"
        seed_list.write_bytes(b"\0".join(str(seed).encode() for seed in seeds) + b"\0")
        results = []
        for driver, label in [(active, "baseline"), (artifact, "candidate")]:
            report = work / (label + ".info")
            check_env = dict(env)
            check_env.update(PROTEUS_COVERAGE_DRIVER=str(driver),
                             PROTEUS_COVERAGE_OUTPUT=str(report),
                             PROTEUS_COVERAGE_SEED_LIST=str(seed_list))
            run_command(command, config["_config_dir"], check_env,
                        timeout=int(config.get("harness_coverage_timeout_seconds", 1800)))
            if not report.is_file() or report.stat().st_size == 0:
                raise HarnessRegression("coverage collector must honor PROTEUS_COVERAGE_OUTPUT")
            results.append(covered(report))
        baseline, candidate = results
        if not baseline:
            raise HarnessRegression("baseline coverage is empty for configured source roots")
        lost = baseline - candidate
        if lost:
            examples = ", ".join(f"{file}:{line}" for file, line in sorted(lost)[:12])
            raise HarnessRegression(f"candidate loses {len(lost)} covered source lines: {examples}")
        target_key = (str(Path(target["file"]).resolve()), int(target["line"]))
        if target_key not in candidate:
            raise HarnessRegression(f"candidate does not cover target {target_key[0]}:{target_key[1]}")
        return {"checked": True, "seed_count": len(seeds),
                "baseline_lines": len(baseline), "candidate_lines": len(candidate),
                "new_lines": len(candidate - baseline), "lost_lines": 0}


def install_artifact(config, decision, artifact, target, env, baseline_trace=None):
    check_file(artifact, "installation", f"generated {decision}", nonempty=(decision != "seed"))
    output_name = "seed_queue_dir" if decision == "seed" else "harness_output_dir"
    check_output(path_of(config, output_name), "installation", output_name, directory=True)
    if decision == "harness":
        check_file(path_of(config, "active_harness"), "installation", "active_harness")
    command = config.get("seed_validate_command" if decision == "seed" else "harness_validate_command")
    if not command:
        raise ValueError(f"{decision} validation command is required before installation")
    if decision == "harness" and config.get("fuzz_command") and not config.get("prepare_fuzz_command"):
        raise ValueError("Harness campaigns need prepare_fuzz_command to rebuild the accepted driver")
    for attempt in range(1 if decision == "seed" else int(config.get("harness_max_repairs", 2)) + 1):
        try:
            run_command(command, config["_config_dir"], env,
                        seed=artifact, driver=artifact, target_line=target["line"],
                        target_file=target["file"])
            break
        except RuntimeError as exc:
            if decision != "harness" or attempt >= int(config.get("harness_max_repairs", 2)):
                raise
            repair = subprocess.run([
                sys.executable, str(Path(__file__).resolve().parent / "generate_harness_main.py"),
                "--sanitize", str(artifact), json.dumps({"type": "compile", "log": str(exc)})],
                cwd=path_of(config, "generation_workdir"), env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                timeout=int(config.get("generation_timeout_seconds", 1800)))
            if repair.returncode:
                raise RuntimeError(f"Harness repair failed: {repair.stdout[-3000:]}")
    checks = None
    if decision == "harness":
        checks = {"capabilities": check_harness_capabilities(config, artifact, baseline_trace or {}, env),
                  "coverage": check_harness_coverage(config, artifact, target, env)}

    destination_dir = path_of(config, "seed_queue_dir" if decision == "seed" else "harness_output_dir")
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination = destination_dir / f"adaptive_{int(time.time() * 1000)}_{artifact.name}"
    shutil.copy2(artifact, destination)
    if checks is not None:
        write_json(Path(str(destination) + ".checks.json"), checks)
    if decision == "seed" and Path(str(artifact) + ".ksy").is_file():
        shutil.copy2(str(artifact) + ".ksy", str(destination) + ".ksy")
    if decision == "harness":
        active = path_of(config, "active_harness")
        backup = active.with_name(active.name + f".before_adaptive_{int(time.time())}")
        shutil.copy2(active, backup)
        temporary = active.with_name(active.name + ".adaptive_tmp")
        shutil.copy2(destination, temporary)
        os.replace(temporary, active)
    return destination


def record(config, data):
    path = path_of(config, "journal_jsonl")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"time": time.time(), **data}, ensure_ascii=False) + "\n")


def resolve_once(config):
    validate_inputs(config, "resolve")
    env = os.environ.copy()
    cwd = config["_config_dir"]
    if config.get("pipeline_command"):
        run_command(config["pipeline_command"], path_of(config, "pipeline_workdir"), env,
                    timeout=int(config.get("pipeline_timeout_seconds", 1800)))
    check_pipeline_outputs(config)
    if config.get("trace_command"):
        run_command(config["trace_command"], cwd, env,
                    trace=path_of(config, "trace_json"),
                    timeout=int(config.get("trace_timeout_seconds", 300)))
    target, block, block_index = select_target(config)
    trace = check_json(path_of(config, "trace_json"), "trace", "trace_json", dict)
    harness = check_file(path_of(config, "active_harness"), "diagnosis", "active_harness").read_text(encoding="utf-8", errors="replace")
    unreachable = prefilter_target(block, trace, harness)
    if unreachable:
        outcome = {"decision": "abort", "target": target, "reason": unreachable}
        record(config, outcome)
        return outcome
    knowledge_path = path_of(config, "static_knowledge_json", required=False)
    knowledge = check_json(knowledge_path, "diagnosis", "static_knowledge_json", dict) if knowledge_path else {}
    mdg_mode = config.get("mdg_mode")
    mdg_path = path_of(config, "metadata_dependency_graph", required=False)
    if mdg_mode is None:
        mdg_mode = "off"
    if mdg_mode == "off":
        mdg = {}
    else:
        if mdg_path is None:
            raise ValueError("MDG mode requires metadata_dependency_graph or --mdg")
        mdg = check_json(mdg_path, "diagnosis", "metadata_dependency_graph", dict)
    if mdg_mode == "hybrid":
        mdg = merge_mdgs(mdg, mdg_from_api_chains(block))
    state_ids = None if mdg_mode == "off" else (
        list(mdg.get("nodes", {})) if isinstance(mdg.get("nodes", {}), dict) else [
            node["id"] for node in mdg.get("nodes", [])])
    prompt = diagnostic_prompt(target, block, trace, harness, knowledge, mdg, mdg_mode)
    forced = forced_harness_diagnosis(config, target, trace)
    diagnosis = forced
    for attempt in range(0 if forced is not None else 3):
        raw_diagnosis = None
        try:
            raw_diagnosis = ask_llm(config, prompt)
            diagnosis = validate_diagnosis(raw_diagnosis, state_ids, trace=trace, target=target, block=block, config=config)
            break
        except ValueError as exc:
            if attempt == 2:
                # A malformed or self-contradictory LLM response must not
                # terminate a long-running campaign.  Remediation is gated
                # by validated evidence, so the safe fallback is to record
                # the inconsistency and continue fuzzing without installing
                # a seed or harness.
                diagnosis = {
                    "decision": "continue",
                    "reason_trace": [
                        "LLM diagnosis remained internally inconsistent after "
                        "three validation attempts; remediation was skipped for safety.",
                        f"diagnosis_validation_error: {exc}",
                    ],
                    "constraints": [],
                    "missing_state": "",
                    "evidence": [
                        "No seed or harness was installed because the diagnosis "
                        "did not pass schema and consistency validation."
                    ],
                    "diagnosis_validation_error": str(exc),
                }
                break
            prompt = {"task": "Correct the inconsistent Algorithm 1 classification. "
                     "Return the full JSON object with decision, reason_trace, "
                     "constraints, missing_state, and evidence. If decision is "
                     "continue, do not state that a seed or harness blocker is "
                     "supported. Error: " + str(exc),
                     "previous_response": raw_diagnosis,
                     "original_evidence": diagnostic_prompt(
                         target, block, trace, harness, knowledge, mdg, mdg_mode)}
    diagnosis["target"] = target
    diagnosis["mdg_enabled"] = mdg_mode != "off"
    diagnosis["mdg_mode"] = mdg_mode
    diagnosis["mdg_state_count"] = len(mdg.get("nodes", {}))
    decision = diagnosis["decision"]
    if decision == "harness":
        if mdg_mode == "off":
            # Without MDG, the model/rule must select an exact source API entry.
            desired = diagnosis.get("chain_api_any")
            chain_index = select_chain_index(block, desired, entry_only=True)
            full_chain = chain_api_names(flatten_chains(block)[chain_index])
            diagnosis["entry_api"] = full_chain[0]
            diagnosis["call_chain"] = [full_chain[0]]
            diagnosis["call_chain_context"] = full_chain
            diagnosis["call_chain_source"] = "source_api_call_chains"
        else:
            mdg_chain = query_mdg(
                mdg, diagnosis["missing_state"], trace.get("states", []))
            diagnosis["entry_api"] = mdg_chain[0] if mdg_chain else ""
            diagnosis["call_chain"] = [diagnosis["entry_api"]] if mdg_chain else []
            diagnosis["call_chain_context"] = mdg_chain
            diagnosis["call_chain_source"] = "metadata_dependency_graph"
        diagnosis["chain_index"] = select_chain_index(
            block, diagnosis.get("chain_api_any") or diagnosis.get("call_chain")
        )
        baseline_path = path_of(config, "capability_baseline_json", required=False)
        if baseline_path is None:
            baseline_path = path_of(config, "journal_jsonl").with_name("capability_baseline.json")
        baseline_path = path_of(config, "capability_baseline_json", required=False)
        if baseline_path is None:
            baseline_path = path_of(config, "journal_jsonl").with_name("capability_baseline.json")
        active_fp = driver_fingerprint(path_of(config, "active_harness"))
        stored = read_json(baseline_path) if baseline_path.is_file() else {}
        required = set(trace.get("called_apis", []))
        if stored.get("driver_fingerprint") == active_fp:
            required.update(stored.get("required_apis", []))
        diagnosis["required_apis"] = sorted(required)
        diagnosis["active_harness"] = harness
    diagnosis_path = path_of(config, "diagnosis_json")
    write_json(diagnosis_path, diagnosis)
    if decision == "continue":
        outcome = {"decision": decision, "target": target}
    else:
        for installation_attempt in range(int(config.get("harness_max_repairs", 2)) + 1):
            try:
                artifact, details = run_generator(config, decision, target, block_index, diagnosis_path)
                installed = install_artifact(
                    config, decision, artifact, target,
                    generation_environment(config, diagnosis_path), baseline_trace=trace)
                break
            except HarnessRegression as exc:
                diagnosis["installation_rejected"] = str(exc)
                write_json(diagnosis_path, diagnosis)
                if installation_attempt < int(config.get("harness_max_repairs", 2)):
                    continue
                outcome = {"decision": "harness_rejected", "target": target,
                           "generated": str(artifact), "reason": str(exc),
                           "preserved_active_harness": str(path_of(config, "active_harness")),
                           "generator": details}
                record(config, outcome)
                return outcome
            except Exception as exc:
                # A failed seed/harness generation or validation must not kill
                # the campaign. Keep the active harness and continue fuzzing.
                diagnosis["remediation_error"] = f"{type(exc).__name__}: {exc}"
                write_json(diagnosis_path, diagnosis)
                outcome = {
                    "decision": f"{decision}_failed",
                    "target": target,
                    "reason": str(exc),
                    "preserved_active_harness": str(path_of(config, "active_harness")),
                }
                record(config, outcome)
                return outcome
        outcome = {"decision": decision, "target": target,
                   "generated": str(artifact), "installed": str(installed),
                   "generator": details}
    record(config, outcome)
    return outcome


def stop_fuzzing(process):
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


_active_fuzz_process = None


def _cleanup_active_fuzz_process():
    """Always clean up the process group owned by this controller."""
    global _active_fuzz_process
    process = _active_fuzz_process
    _active_fuzz_process = None
    if process is not None:
        stop_fuzzing(process)


def _handle_shutdown(signum, _frame):
    """Stop AFL++ before controller termination (tmux, timeout, or Ctrl-C)."""
    _cleanup_active_fuzz_process()
    raise SystemExit(128 + signum)


atexit.register(_cleanup_active_fuzz_process)


def campaign(config, once=False):
    global _active_fuzz_process
    validate_inputs(config, "campaign")
    deadline = time.monotonic() + float(config.get("budget_hours", 24)) * 3600
    rounds = 0
    while time.monotonic() < deadline and rounds < int(config.get("max_rounds", 20)):
        env = os.environ.copy()
        run_command(config.get("prepare_fuzz_command"), config["_config_dir"], env)
        process = subprocess.Popen(config["fuzz_command"], shell=True,
                                   cwd=config["_config_dir"], env=env,
                                   start_new_session=True)
        _active_fuzz_process = process
        detector = PlateauDetector(float(config["plateau_minutes"]) * 60,
                                   int(config.get("min_gain", 1)),
                                   float(config.get("min_runtime_minutes", 0)) * 60)
        try:
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"Fuzzing command exited early: {process.returncode}")
                run_command(config.get("coverage_refresh_command"), config["_config_dir"], env)
                coverage = check_coverage(path_of(config, "coverage_lcov"))
                if detector.observe(coverage, time.monotonic()):
                    break
                time.sleep(min(float(config.get("poll_seconds", 60)),
                               max(0, deadline - time.monotonic())))
            else:
                break
        finally:
            stop_fuzzing(process)
            _active_fuzz_process = None
        if time.monotonic() >= deadline:
            break
        try:
            run_command(config.get("coverage_refresh_command"), config["_config_dir"], env)
            check_coverage(path_of(config, "coverage_lcov"), "plateau coverage")
            outcome = resolve_once(config)
        except FileValidationError as exc:
            # Record a failed remediation, never install incomplete evidence.
            # The next cycle can keep fuzzing with the existing harness.
            outcome = {"decision": "input_failed", "stage": exc.stage, "reason": str(exc)}
            record(config, outcome)
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            # The fuzz process is already stopped. Preserve its inputs/driver,
            # record the failed intervention, then prepare a fresh next round.
            outcome = {"decision": "remediation_failed", "reason": str(exc),
                       "error_type": type(exc).__name__}
            record(config, outcome)
        rounds += 1
        print(json.dumps({"round": rounds, **outcome}, ensure_ascii=False), flush=True)
        if once:
            break
    return rounds


def main():
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, _handle_shutdown)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["resolve", "campaign"])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--once", action="store_true", help="Stop after the first plateau and resolution")
    parser.add_argument("--mdg-mode", choices=["off", "file", "hybrid"],
                        help="MDG mode: off, file, or hybrid")
    parser.add_argument("--mdg", type=Path,
                        help="Override metadata_dependency_graph with this JSON path")
    parser.add_argument("--enable-mdg", action="store_true",
                        help="Compatibility alias for --mdg-mode file")
    parser.add_argument("--check-only", action="store_true",
                        help="Validate configured inputs without running commands or starting fuzzing")
    args = parser.parse_args()
    config_path = args.config.resolve()
    try:
        config = check_json(config_path, "preflight", "--config", dict)
        config["_config_dir"] = config_path.parent
        if args.enable_mdg:
            if args.mdg_mode and args.mdg_mode == "off":
                parser.error("--enable-mdg conflicts with --mdg-mode off")
            config["mdg_mode"] = "file"
        if args.mdg_mode:
            config["mdg_mode"] = args.mdg_mode
        if args.mdg:
            config["metadata_dependency_graph"] = str(args.mdg)
            if not args.mdg_mode and not args.enable_mdg:
                config["mdg_mode"] = "file"
        validate_inputs(config, args.mode)
        if args.check_only:
            print(json.dumps({"status": "preflight_ok", "mode": args.mode,
                              "config": str(config_path)}, ensure_ascii=False), flush=True)
            return
        if args.mode == "resolve":
            print(json.dumps(resolve_once(config), ensure_ascii=False), flush=True)
        else:
            campaign(config, args.once)
    except FileValidationError as exc:
        parser.exit(2, str(exc) + "\n")


if __name__ == "__main__":
    main()
