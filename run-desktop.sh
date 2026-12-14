#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  echo "[env] creating virtual environment..."
  python3 -m venv .venv
fi
if ! ./.venv/bin/python -c "import flask, reportlab" >/dev/null 2>&1; then
  echo "[env] installing dependencies (small: Flask, ReportLab, Scapy)..."
  ./.venv/bin/python -m pip install --upgrade pip
  ./.venv/bin/pip install -r requirements.txt
fi

for t in nmap arp-scan tshark tcpdump mtr suricata zeek snmpget; do
  command -v "$t" >/dev/null 2>&1 || echo "[info] $t not installed: its module will show as unavailable"
done

PYTHON_BIN="./.venv/bin/python"
if [ -x ./.venv/bin/danet-python ] && command -v getcap >/dev/null 2>&1 \
   && getcap "$(readlink -f ./.venv/bin/danet-python)" 2>/dev/null | grep -q 'cap_net_raw'; then
  PYTHON_BIN="./.venv/bin/danet-python"
  echo "[sensor] using dedicated CAP_NET_RAW interpreter"
fi
exec "$PYTHON_BIN" desktop.py "$@"
