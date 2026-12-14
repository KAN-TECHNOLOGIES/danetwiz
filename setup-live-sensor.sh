#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "[DANET] Configuring live sensor permissions..."

if [ ! -x .venv/bin/python ]; then
    echo "[ERROR] Python virtual environment not found."
    exit 1
fi

if ! command -v setcap >/dev/null 2>&1; then
    echo "[ERROR] setcap is missing. Install libcap2-bin separately."
    exit 1
fi

cp -Lf .venv/bin/python .venv/bin/danet-python

PYTHON_PATH="$(readlink -f .venv/bin/danet-python)"

sudo setcap cap_net_raw+ep "$PYTHON_PATH"

echo
echo "[DANET] Verifying permissions..."
getcap "$PYTHON_PATH"

echo
echo "[SUCCESS] Live sensor permissions configured."
echo "[NEXT] Start DANET using ./run.sh"
