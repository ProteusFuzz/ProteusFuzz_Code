"""Read the diagnostic agent's structured handoff without storing API secrets."""

import json
import os
from pathlib import Path


def load_reason_trace(expected_decision=None):
    name = os.environ.get("PROTEUS_REASON_TRACE_PATH")
    if not name:
        return {}
    path = Path(name)
    if path.stat().st_size > 128_000:
        raise ValueError("Diagnostic handoff is too large")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Diagnostic handoff must be a JSON object")
    if expected_decision and data.get("decision") != expected_decision:
        raise ValueError(f"Expected {expected_decision} diagnosis")
    return data
