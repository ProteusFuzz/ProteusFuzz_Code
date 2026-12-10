#!/usr/bin/env python3
"""Trigger one remediation phase after a sustained coverage plateau.

The coverage producer (LCOV collection or AFL++) runs independently. This
process observes its snapshots and invokes the configured command once.
"""

import argparse
import json
import re
import subprocess
import time
from pathlib import Path


def lcov_covered_lines(path: Path) -> int:
    """Count distinct covered (source file, line) pairs across LCOV records."""
    covered = set()
    source = None
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if raw.startswith("SF:"):
            source = raw[3:]
        elif raw.startswith("DA:") and source:
            fields = raw[3:].split(",")
            if len(fields) >= 2 and int(fields[1]) > 0:
                covered.add((source, int(fields[0])))
    return len(covered)


def afl_covered_edges(paths: list[Path]) -> int:
    """Sum per-instance AFL++ edge counts (a progress proxy, not a union)."""
    counts = []
    for path in paths:
        # The default AFL++ instance is named "default". A custom -M/-S name
        # produces another subdirectory, so discover stats within this run.
        candidates = [path] if path.is_file() else (
            list(path.parent.parent.rglob("fuzzer_stats"))
            if path.name == "fuzzer_stats" and path.parent.parent.is_dir() else [])
        for candidate in candidates:
            match = re.search(r"^edges_found\s*:\s*(\d+)\s*$",
                              candidate.read_text(errors="replace"), re.M)
            if match:
                counts.append(int(match.group(1)))
    if not counts:
        raise FileNotFoundError("No readable AFL++ fuzzer_stats with edges_found")
    return sum(counts)


class PlateauDetector:
    def __init__(self, plateau_seconds: float, min_gain: int = 1, min_runtime: float = 0):
        if plateau_seconds <= 0 or min_gain <= 0 or min_runtime < 0:
            raise ValueError("plateau_seconds and min_gain must be positive; min_runtime cannot be negative")
        self.plateau_seconds = plateau_seconds
        self.min_gain = min_gain
        self.min_runtime = min_runtime
        self.started = None
        self.last_gain = None
        self.best = None

    def observe(self, value: int, now: float) -> bool:
        if self.started is None:
            self.started = self.last_gain = now
            self.best = value
            return False
        if value < self.best:
            # A replaced or incomplete snapshot must not reset the plateau.
            return False
        if value >= self.best + self.min_gain:
            self.best = value
            self.last_gain = now
        return now - self.started >= self.min_runtime and now - self.last_gain >= self.plateau_seconds


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lcov", type=Path, help="LCOV report refreshed by the coverage collector")
    parser.add_argument("--afl-stats", type=Path, nargs="*", help="AFL++ fuzzer_stats paths")
    parser.add_argument("--plateau-minutes", type=float, required=True)
    parser.add_argument("--min-runtime-minutes", type=float, default=0)
    parser.add_argument("--min-gain", type=int, default=1)
    parser.add_argument("--poll-seconds", type=float, default=60)
    parser.add_argument("--max-hours", type=float, default=24)
    parser.add_argument("--remediation-command", required=True,
                        help="Shell command to run once at plateau; e.g. cd coverageAnalysis && ./run_pipeline.sh")
    parser.add_argument("--state-file", type=Path, help="JSON status file for audit and restart safety")
    args = parser.parse_args()
    if bool(args.lcov) == bool(args.afl_stats):
        parser.error("choose exactly one of --lcov or --afl-stats")
    if args.poll_seconds <= 0 or args.max_hours <= 0:
        parser.error("--poll-seconds and --max-hours must be positive")
    try:
        detector = PlateauDetector(args.plateau_minutes * 60, args.min_gain,
                                   args.min_runtime_minutes * 60)
    except ValueError as exc:
        parser.error(str(exc))
    if args.state_file and args.state_file.exists():
        state = json.loads(args.state_file.read_text())
        if state.get("triggered"):
            print("Remediation already triggered according to state file")
            return 0
    deadline = time.monotonic() + args.max_hours * 3600
    while time.monotonic() < deadline:
        try:
            value = lcov_covered_lines(args.lcov) if args.lcov else afl_covered_edges(args.afl_stats)
        except (FileNotFoundError, ValueError) as exc:
            print(f"Waiting for coverage snapshot: {exc}", flush=True)
            time.sleep(args.poll_seconds)
            continue
        now = time.monotonic()
        plateau = detector.observe(value, now)
        print(f"coverage={value} plateau_seconds={now - detector.last_gain:.0f}", flush=True)
        if plateau:
            state = {"triggered": True, "coverage": value, "command": args.remediation_command,
                     "triggered_at": time.time()}
            if args.state_file:
                args.state_file.parent.mkdir(parents=True, exist_ok=True)
                args.state_file.write_text(json.dumps(state, indent=2))
            exit_code = subprocess.call(args.remediation_command, shell=True)
            if args.state_file:
                state["exit_code"] = exit_code
                args.state_file.write_text(json.dumps(state, indent=2))
            return exit_code
        time.sleep(min(args.poll_seconds, max(0, deadline - now)))
    print("No plateau before deadline", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
