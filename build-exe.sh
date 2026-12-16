#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[ -d .venv-build ] || python3 -m venv .venv-build
./.venv-build/bin/python -m pip install --quiet --upgrade pip "Flask>=3.0,<4" "reportlab>=4.0" certifi pyinstaller
if [[ " $* " == *" --with-scapy "* ]]; then ./.venv-build/bin/pip install --quiet "scapy>=2.5"; fi
./.venv-build/bin/python build_exe.py "$@"
