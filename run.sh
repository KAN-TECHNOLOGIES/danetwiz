#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  echo "[env] creating virtual environment..."
  python3 -m venv .venv
fi
if ! ./.venv/bin/python -c "import flask, scapy, reportlab" >/dev/null 2>&1; then
  echo "[env] installing Python dependencies..."
  ./.venv/bin/python -m pip install --upgrade pip
  ./.venv/bin/pip install -r requirements.txt
fi

if ! command -v nmap >/dev/null 2>&1; then echo "[warn] nmap missing: sudo apt install nmap"; fi
if ! command -v arp-scan >/dev/null 2>&1; then echo "[warn] arp-scan missing: sudo apt install arp-scan"; fi
if ! command -v tshark >/dev/null 2>&1; then echo "[info] tshark missing: PCAP analysis will be disabled (sudo apt install tshark)"; fi
if ! command -v boltscan >/dev/null 2>&1; then echo "[info] boltscan missing: optional host scan tool unavailable"; fi

KALI_IP=$(hostname -I | awk '{print $1}')
PORT="${DANET_WIZ_PORT:-${BANET_PORT:-5000}}"
echo "[danet-wiz] http://${KALI_IP}:${PORT}"
echo "[danet-wiz] command centre: http://${KALI_IP}:${PORT}/dashboard"
echo "[danet-wiz] DANET WIZ $(cat VERSION 2>/dev/null || echo 1.1.2) · local LAN mode. Keep this service on your trusted lab network."
PYTHON_BIN="./.venv/bin/python"
if [ -x ./.venv/bin/danet-python ] && command -v getcap >/dev/null 2>&1; then
  if getcap "$(readlink -f ./.venv/bin/danet-python)" 2>/dev/null | grep -q 'cap_net_raw'; then
    PYTHON_BIN="./.venv/bin/danet-python"
    echo "[sensor] using dedicated CAP_NET_RAW interpreter"
  else
    echo "[sensor] danet-python exists but has no cap_net_raw capability; run ./setup-live-sensor.sh"
  fi
else
  echo "[sensor] no capability-enabled interpreter found; live packet capture may report PermissionError"
fi
exec "$PYTHON_BIN" app.py
