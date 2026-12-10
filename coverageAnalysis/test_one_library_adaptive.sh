#!/usr/bin/env bash
set -Eeuo pipefail

readonly DEFAULT_REPO="/home/bigdata/ProteusFuzz_Code-main"

usage() {
  cat <<'USAGE'
Run one ProteusFuzz adaptive-strategy test for a single library.

Usage:
  PROTEUS_LLM_API_KEY=... test_one_library_adaptive.sh \
    --library NAME --config FILE [options]

Required:
  --library NAME        Library label used for logs (for example: cjson).
  --config FILE         Adaptive controller JSON config for this library.

Options:
  --mode MODE           resolve (default) or campaign.
                        resolve: diagnose/remediate one collected plateau.
                        campaign: fuzz until one plateau, then remediate once.
  --repo DIR            ProteusFuzz repository (default: /home/bigdata/ProteusFuzz_Code-main).
  --log-dir DIR         Log root (default: REPO/work/adaptive-library-tests).
  --timeout SECONDS     Overall controller timeout (default: 7200).
  --preflight-only      Validate config and LLM access without running the controller.
  --skip-api-check      Skip the small LLM connectivity request.
  -h, --help            Show this help.

Environment:
  PROTEUS_LLM_API_KEY   Required unless --skip-api-check is used. Never written to disk.
  PROTEUS_LLM_API_URL   Optional API URL override (default comes from the JSON config).
  PROTEUS_DIAGNOSTIC_MODEL  Optional diagnostic model override.
  PROTEUS_LLM_MODEL     Optional generation model override.

Examples:
  PROTEUS_LLM_API_KEY='...' ./coverageAnalysis/test_one_library_adaptive.sh \
    --library cjson --config /data/cjson/adaptive_config.json

  PROTEUS_LLM_API_KEY='...' ./coverageAnalysis/test_one_library_adaptive.sh \
    --library cjson --config /data/cjson/adaptive_config.json --mode campaign
USAGE
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

library=""
config=""
mode="resolve"
repo="$DEFAULT_REPO"
log_root=""
timeout_seconds="7200"
preflight_only=0
skip_api_check=0

while (($#)); do
  case "$1" in
    --library) [[ $# -ge 2 ]] || die "--library needs a value"; library="$2"; shift 2 ;;
    --config) [[ $# -ge 2 ]] || die "--config needs a value"; config="$2"; shift 2 ;;
    --mode) [[ $# -ge 2 ]] || die "--mode needs a value"; mode="$2"; shift 2 ;;
    --repo) [[ $# -ge 2 ]] || die "--repo needs a value"; repo="$2"; shift 2 ;;
    --log-dir) [[ $# -ge 2 ]] || die "--log-dir needs a value"; log_root="$2"; shift 2 ;;
    --timeout) [[ $# -ge 2 ]] || die "--timeout needs a value"; timeout_seconds="$2"; shift 2 ;;
    --preflight-only) preflight_only=1; shift ;;
    --skip-api-check) skip_api_check=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n "$library" ]] || die "--library is required"
[[ "$library" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || die "invalid library name: $library"
[[ -n "$config" ]] || die "--config is required"
[[ "$mode" == "resolve" || "$mode" == "campaign" ]] || die "--mode must be resolve or campaign"
[[ "$timeout_seconds" =~ ^[1-9][0-9]*$ ]] || die "--timeout must be a positive integer"

repo="$(cd "$repo" 2>/dev/null && pwd)" || die "repository not found: $repo"
config="$(cd "$(dirname "$config")" 2>/dev/null && pwd)/$(basename "$config")"
[[ -f "$config" ]] || die "config not found: $config"
[[ -x "$repo/.venv/bin/python" ]] || die "Python environment missing: $repo/.venv/bin/python"
[[ -x "$repo/coverageAnalysis/run_adaptive.sh" ]] || die "adaptive runner missing: $repo/coverageAnalysis/run_adaptive.sh"
command -v timeout >/dev/null 2>&1 || die "GNU timeout is required"

if [[ -z "$log_root" ]]; then
  log_root="$repo/work/adaptive-library-tests"
fi
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
run_dir="$log_root/$library/$timestamp"
mkdir -p "$run_dir"
log_file="$run_dir/${mode}.log"

export PATH="$repo/.venv/bin:$PATH"
printf '[adaptive-test] library=%s mode=%s\n' "$library" "$mode"
printf '[adaptive-test] config=%s\n' "$config"
printf '[adaptive-test] run_dir=%s\n' "$run_dir"

"$repo/.venv/bin/python" - "$config" "$mode" <<'PY'
import json
import sys
from pathlib import Path

config_path = Path(sys.argv[1]).resolve()
mode = sys.argv[2]
try:
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    raise SystemExit(f"invalid JSON config: {exc}")

required = {
    "selected_target_json", "knowledge_json", "trace_json", "active_harness",
    "generation_workdir", "diagnosis_json", "journal_jsonl",
    "seed_validate_command", "harness_validate_command",
    "seed_queue_dir", "harness_output_dir",
}
if mode == "campaign":
    required |= {"fuzz_command", "coverage_lcov", "plateau_minutes"}

missing = sorted(key for key in required if cfg.get(key) in (None, ""))
if missing:
    raise SystemExit("missing config fields: " + ", ".join(missing))

def resolve(value):
    path = Path(value).expanduser()
    return path if path.is_absolute() else config_path.parent / path

placeholder_hits = []
for key, value in cfg.items():
    if isinstance(value, str) and ("/path/to/" in value or "YOUR_" in value):
        placeholder_hits.append(key)
if placeholder_hits:
    raise SystemExit("unreplaced placeholders in: " + ", ".join(sorted(placeholder_hits)))

input_paths = ["active_harness"]
if not cfg.get("pipeline_command"):
    input_paths += ["selected_target_json", "knowledge_json"]
if not cfg.get("trace_command"):
    input_paths.append("trace_json")
for optional in ("static_knowledge_json", "metadata_dependency_graph"):
    if cfg.get(optional):
        input_paths.append(optional)
missing_files = [f"{key}={resolve(cfg[key])}" for key in input_paths
                 if not resolve(cfg[key]).is_file()]
if missing_files:
    raise SystemExit("missing input files:\n  " + "\n  ".join(missing_files))

workdir = resolve(cfg["generation_workdir"])
if not workdir.is_dir():
    raise SystemExit(f"generation_workdir is not a directory: {workdir}")
if cfg.get("pipeline_workdir") and not resolve(cfg["pipeline_workdir"]).is_dir():
    raise SystemExit(f"pipeline_workdir is not a directory: {resolve(cfg['pipeline_workdir'])}")

selected = None
knowledge = None
trace = None
selected_path = resolve(cfg["selected_target_json"])
knowledge_path = resolve(cfg["knowledge_json"])
trace_path = resolve(cfg["trace_json"])
if selected_path.is_file():
    selected = json.loads(selected_path.read_text(encoding="utf-8"))
    if not isinstance(selected.get("selected_target"), dict):
        raise SystemExit("selected_target_json has no selected_target object")
if knowledge_path.is_file():
    knowledge = json.loads(knowledge_path.read_text(encoding="utf-8"))
    if not isinstance(knowledge, list) or not knowledge:
        raise SystemExit("knowledge_json must be a non-empty JSON list")
if trace_path.is_file():
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    if not isinstance(trace.get("called_apis"), list):
        raise SystemExit("trace_json must contain called_apis as a list")
    if not isinstance(trace.get("observed_values"), dict):
        raise SystemExit("trace_json must contain observed_values as an object")

for key in ("diagnosis_json", "journal_jsonl", "seed_queue_dir", "harness_output_dir"):
    resolve(cfg[key]).parent.mkdir(parents=True, exist_ok=True)

if selected:
    print("[preflight] target=" + json.dumps(selected["selected_target"], ensure_ascii=False))
else:
    print("[preflight] target will be generated by pipeline_command")
print("[preflight] knowledge_blocks={} called_apis={}".format(
    len(knowledge) if knowledge else "pending",
    len(trace["called_apis"]) if trace else "pending"))
PY

if ((skip_api_check == 0)); then
  [[ -n "${PROTEUS_LLM_API_KEY:-}" ]] || die "set PROTEUS_LLM_API_KEY or use --skip-api-check"
  "$repo/.venv/bin/python" - "$config" <<'PY'
import json
import os
import sys
import urllib.error
import urllib.request

cfg = json.load(open(sys.argv[1], encoding="utf-8"))
url = os.environ.get("PROTEUS_LLM_API_URL") or cfg.get("api_url", "")
if not url:
    raise SystemExit("no API URL in PROTEUS_LLM_API_URL or config api_url")
url = url.rstrip("/")
if not url.endswith("/chat/completions"):
    url += "/chat/completions" if url.endswith("/v1") else "/v1/chat/completions"
model = (os.environ.get("PROTEUS_DIAGNOSTIC_MODEL") or
         cfg.get("diagnostic_model", "claude-opus-4-7"))
body = json.dumps({
    "model": model,
    "messages": [{"role": "user", "content": "Return only this JSON: {\"status\":\"ok\"}"}],
    "temperature": 0,
    "max_tokens": 32,
}).encode()
request = urllib.request.Request(url, data=body, headers={
    "Authorization": "Bearer " + os.environ["PROTEUS_LLM_API_KEY"],
    "Content-Type": "application/json",
})
try:
    with urllib.request.urlopen(request, timeout=90) as response:
        reply = json.load(response)
except urllib.error.HTTPError as exc:
    detail = exc.read(500).decode(errors="replace")
    raise SystemExit(f"LLM API check failed: HTTP {exc.code}: {detail}") from exc
except OSError as exc:
    raise SystemExit(f"LLM API check failed: {exc}") from exc
if not reply.get("choices"):
    raise SystemExit("LLM API check returned no choices")
print(f"[preflight] LLM API reachable; model={model}")
PY
else
  printf '[preflight] LLM API check skipped\n'
fi

if ((preflight_only)); then
  printf '[adaptive-test] preflight passed; controller not started\n'
  exit 0
fi

printf '[adaptive-test] starting controller (timeout=%ss)\n' "$timeout_seconds"
controller_args=("$mode" --config "$config")
if [[ "$mode" == "campaign" ]]; then
  controller_args+=(--once)
fi

set +e
timeout --signal=TERM --kill-after=30s "$timeout_seconds" \
  "$repo/coverageAnalysis/run_adaptive.sh" "${controller_args[@]}" \
  2>&1 | tee "$log_file"
status=${PIPESTATUS[0]}
set -e

if [[ $status -eq 124 ]]; then
  die "controller timed out; see $log_file"
elif [[ $status -ne 0 ]]; then
  die "controller failed with status $status; see $log_file"
fi

"$repo/.venv/bin/python" - "$config" "$run_dir/summary.json" "$library" "$mode" <<'PY'
import json
import sys
from pathlib import Path

cfg = json.load(open(sys.argv[1], encoding="utf-8"))
base = Path(sys.argv[1]).resolve().parent
def resolve(value):
    path = Path(value).expanduser()
    return path if path.is_absolute() else base / path

diagnosis_path = resolve(cfg["diagnosis_json"])
journal_path = resolve(cfg["journal_jsonl"])
summary = {
    "library": sys.argv[3],
    "mode": sys.argv[4],
    "config": str(Path(sys.argv[1]).resolve()),
    "diagnosis": json.loads(diagnosis_path.read_text(encoding="utf-8")) if diagnosis_path.is_file() else None,
    "last_journal_record": None,
}
if journal_path.is_file():
    lines = [line for line in journal_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if lines:
        summary["last_journal_record"] = json.loads(lines[-1])
Path(sys.argv[2]).write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("[adaptive-test] summary=" + sys.argv[2])
PY

printf '[adaptive-test] PASS library=%s mode=%s\n' "$library" "$mode"
