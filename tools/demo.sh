#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 tools/lab.py up
python3 tools/lab.py refresh
python3 -u tests/live_demo.py
SCP_DEMO=1 python3 tests/runtime_review.py
python3 tools/lab.py ps
