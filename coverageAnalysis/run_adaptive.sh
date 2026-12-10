#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON="$REPO_DIR/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  echo "Python 3.12 environment missing at $PYTHON" >&2
  exit 1
fi
export PATH="$REPO_DIR/.venv/bin:$PATH"
exec "$PYTHON" "$SCRIPT_DIR/adaptive_controller.py" "$@"
