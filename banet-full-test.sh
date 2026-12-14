#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")"

PY="$PWD/.venv/bin/python"
if [[ ! -x "$PY" ]]; then
  echo "[BANET] Virtual environment not found. Creating it..."
  python3 -m venv .venv
fi
if ! "$PY" -c "import flask, scapy, reportlab" >/dev/null 2>&1; then
  echo "[BANET] Installing Python dependencies..."
  "$PY" -m pip install --upgrade pip
  "$PY" -m pip install -r requirements.txt
fi

echo "[BANET] Checking sudo access for Nmap/ARP/TShark..."
if command -v sudo >/dev/null 2>&1; then
  sudo -v || {
    echo "[WARN] sudo authentication was not granted. Network discovery and live capture may be limited."
  }
else
  echo "[WARN] sudo is unavailable. Privileged scans/capture may be limited."
fi

echo "[BANET] Starting complete test. This can take several minutes."
exec "$PY" banet_full_test.py
