#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Align compile_commands.json "file" entries to [file_mappings].target_source_file in config.toml.
- Priority: map by basename to target_source_file (if multiple candidates, use heuristics).
- Fallback: for unmatched entries, try replacing 'build_asan' -> 'code' (only if target exists).
- Output is written to [general].output_dir/compile_commands.json
"""

from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from typing import Dict, List, Tuple

# toml
try:
    import tomllib  # py311+
except ModuleNotFoundError:
    import toml as tomllib  # type: ignore

# ---------------- Utils ----------------
def load_toml(p: Path) -> dict:
    if not p.exists():
        print(f"[ERR] config not found: {p}", file=sys.stderr)
        sys.exit(2)
    with p.open("rb") as f:
        return tomllib.load(f)

def to_abs(p: str | Path) -> Path:
    return Path(p).expanduser().resolve()

def guess_code_from_build(p: Path) -> Path | None:
    # Simple heuristic: replace the first 'build_asan' with 'code'
    parts = list(p.parts)
    if "build_asan" in parts:
        i = parts.index("build_asan")
        parts[i] = "code"
        return Path(*parts)
    return None

def longest_common_tail_score(a: Path, b: Path) -> int:
    ax = list(a.parts)[::-1]
    bx = list(b.parts)[::-1]
    n = 0
    for i in range(min(len(ax), len(bx))):
        if ax[i] != bx[i]:
            break
        n += 1
    return n

# ---------------- Core ----------------
def main():
    ap = argparse.ArgumentParser(description="Align compile_commands 'file' to target_source_file")
    ap.add_argument("--config", default="config.toml", help="Path to config.toml (default: ./config.toml)")
    ap.add_argument("--output-dir", default=None, help="Override output dir (default: [general].output_dir)")
    ap.add_argument("--dry-run", action="store_true", help="Only show summary, do not write file")
    args = ap.parse_args()

    cfg = load_toml(to_abs(args.config))

    # 1) Read input/output paths
    try:
        cc_in = cfg["inputs"]["compile_commands"]
    except KeyError:
        print("[ERR] inputs.compile_commands not set in config.toml", file=sys.stderr)
        sys.exit(2)
    cc_path = to_abs(cc_in)
    if cc_path.is_dir():
        cc_path = cc_path / "compile_commands.json"
    if not cc_path.exists():
        print(f"[ERR] compile_commands.json not found at: {cc_path}", file=sys.stderr)
        sys.exit(2)

    out_dir = to_abs(args.output_dir) if args.output_dir else None
    if out_dir is None:
        try:
            out_dir = to_abs(cfg["general"].get("output_dir") or cfg["general"].get("ouput_dir"))
        except Exception:
            print("[ERR] general.output_dir not set (or typo 'ouput_dir')", file=sys.stderr)
            sys.exit(2)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_cc = out_dir / "compile_commands.json"

    # 2) Read target_source_file (allow str or list)
    tsf = []
    try:
        tsf_val = cfg["file_mappings"]["target_source_file"]
        if isinstance(tsf_val, str):
            tsf = [tsf_val]
        elif isinstance(tsf_val, list):
            tsf = tsf_val
    except KeyError:
        tsf = []

    targets_abs: List[Path] = [to_abs(x) for x in tsf]
    # name -> [Path, ...]
    by_name: Dict[str, List[Path]] = {}
    for p in targets_abs:
        by_name.setdefault(p.name, []).append(p)

    # 3) Read compile_commands
    data = json.loads(cc_path.read_text())

    # Stats
    n_total = len(data)
    n_target_matched = 0
    n_target_ambiguous = 0
    n_guess_code = 0
    n_unchanged = 0

    # 4) Alignment logic
    for entry in data:
        try:
            f0 = Path(entry.get("file", "")).resolve()
        except Exception:
            f0 = Path(entry.get("file", ""))  # Keep original if parsing fails
        name = f0.name

        chosen: Path | None = None

        # 4.1 Priority: map by basename to target_source_file
        cands = by_name.get(name, [])
        if len(cands) == 1:
            chosen = cands[0]
        elif len(cands) > 1:
            # Heuristics: 1) replace build_asan->code and check for exact match
            guess = guess_code_from_build(f0)
            if guess and guess in cands:
                chosen = guess
            else:
                # 2) choose the candidate with the most similar tail path
                scores = [(longest_common_tail_score(f0, c), c) for c in cands]
                scores.sort(key=lambda x: x[0], reverse=True)
                if scores and scores[0][0] > 0 and (len(scores) == 1 or scores[0][0] > scores[1][0]):
                    chosen = scores[0][1]
                else:
                    n_target_ambiguous += 1  # Multiple candidates, no unique choice
        # 4.2 Fallback: try build_asan->code for unmatched entries (only if exists)
        if chosen is None:
            guess = guess_code_from_build(f0)
            if guess and guess.exists():
                chosen = guess
                n_guess_code += 1

        # 4.3 Apply or keep unchanged
        if chosen is None:
            n_unchanged += 1
            continue

        if str(chosen) != entry.get("file"):
            entry["file"] = str(chosen)
            # Do not change "directory"/"arguments": relative -I uses directory as base; later we absolutize -I

            if name in by_name:
                n_target_matched += 1  # Matched target alignment
            else:
                # Only a build_asan->code guess
                pass

    # 5) Output/stats
    if args.dry_run:
        print(f"[DRY-RUN] total={n_total}, target_matched={n_target_matched}, "
              f"ambiguous={n_target_ambiguous}, guess_code={n_guess_code}, unchanged={n_unchanged}")
        return

    out_cc.write_text(json.dumps(data, indent=2))
    print(f"[OK] wrote: {out_cc}")
    print(f"[SUM] total={n_total}, target_matched={n_target_matched}, "
          f"ambiguous={n_target_ambiguous}, guess_code={n_guess_code}, unchanged={n_unchanged}")
    if n_target_ambiguous:
        print("[WARN] Some basenames map to multiple targets; kept original for those. "
              "Recommendation: set target_source_file in config.toml to **absolute and unique** paths.")

if __name__ == "__main__":
    main()
