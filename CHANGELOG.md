# DANET WIZ 1.1.1 — Fixes and lightweight executable

## Why the desktop window crashed
- `./run-desktop.sh` aborted with "Incompatible processor. This Qt build requires sse4.1 sse4.2 popcnt". Qt WebEngine cannot start on older/low-end CPUs, and the failure is a hard abort that Python cannot catch.
- The launcher now opens your normal browser (a compact app window when Chromium/Chrome/Edge is installed). Qt is no longer a dependency. `--window` still tries a native window, and falls back automatically when the CPU is unsupported.

## Lightweight
- Removed the `openai` SDK (pydantic, httpx, anyio, jiter...) and `pywebview[qt]` (~300 MB). AI calls use a small stdlib client with the same providers and settings.
- `build-exe.sh` builds a single-file executable (`dist/danet`) that needs no Python, Qt or pip on the target machine.
- Packaged builds keep data in `~/.local/share/danet` (override with `DANET_HOME`); a `.env` is created there on first run.

## Windows + automated releases
- Windows support for network detection, ping, ARP fallback and data folder (`%APPDATA%\DANET`). `nmap` (with Npcap) is still needed for device discovery on Windows; `arp-scan` is Linux-only.
- `.github/workflows/release.yml`: on a `v*` tag it runs the tests, builds `danet-linux-x86_64` and `danet-windows-x86_64.exe` with PyInstaller, smoke-tests each, and publishes them (with SHA-256 files) to a GitHub Release.
- `build_exe.py` is the cross-platform build script used locally and by CI.

## Bugs fixed
- POST `/cancel`, `/api/events/<id>`, `/api/investigations*` returned HTTP 415 when the body was not JSON.
- `/sniff?count=abc` and `/api/tls-audit` with a non-numeric port crashed with HTTP 500; now 400 with a message. Sniff count is capped.
- `/boltscan` for an out-of-scope IP crashed with 500; now 403.
- PDF report crashed when a limitation text contained `<` or `&`.
- Scans found zero devices when `sudo -n` was unavailable (non-root, no passwordless sudo): privileged tools now run directly when root, via `sudo -n` when usable, otherwise unprivileged fallbacks (`nmap -sT`, no `-O`).
- `tshark_fields` mapped columns to the wrong names when an invalid field was filtered out.
- The OpenSSH "outdated version" check could never fire (it ignored the Nmap product field).
- AI phrasing prompt contained literal `\n` instead of newlines.
- IPv4-mapped IPv6 loopback (`::ffff:127.0.0.1`) was rejected by the LAN filter.
- Chat crashed if the model returned valid JSON that was not an object, or an empty retry.
- Missing `static/audio/scan-loop.mp3` (404 on every chat page load).
- System DNS timing now falls back to the resolver when `dig` is not installed.
- Version strings aligned to 1.1.x.

# DANET WIZ 1.1.0 — Changes

## Selectable AI provider
- Added Groq, NVIDIA NIM, OpenRouter, OpenAI and Google Gemini. Choose the active provider in Settings → AI provider; each has its own key and model, plus a Test button.
- Optional fallback: if the active provider fails, DANET tries the other configured providers.
- Keys are stored in `data/ai_settings.json` (mode 0600), never returned to the browser, and can only be changed from the operator machine (`DANET_COMMAND_CLIENTS`). Existing `GROQ_API_KEY` in `.env` keeps working.
- Chat, diagnosis phrasing and the new analyst all use the selected provider.

## Desktop window
- `./run-desktop.sh` opens DANET in its own native window (pywebview + Qt WebEngine). The server binds to 127.0.0.1 only. `./run.sh` (browser/LAN mode) is unchanged.

## Nine modules
- 01 Network discovery: scan history with new and missing devices (Nmap/ARP engine unchanged).
- 02 Traffic intelligence: bounded TShark or tcpdump captures stored as SHA-256-hashed pcap references; protocols, pairs, packet and bit rates, scan-like pattern notes; ntopng status/flow counters.
- 03 Threat detection: Suricata eve.json and Zeek notice/weird ingestion (automatic every 15 s), correlated to known devices, mirrored into the Live alert centre; offline Suricata/Zeek analysis of stored captures.
- 04 Network pulse: ICMP/TCP monitoring with down (3 failures), recovery and instability events and 24 h uptime.
- 05 Infrastructure intelligence: SNMP v1/v2c/v3 polling of uptime, interfaces, bandwidth (counter-wrap aware), CPU/memory where available.
- 06 Network diagnostics: MTR with plain-language reading that separates router rate-limiting from real loss.
- 07 Network forensics: evidence register with integrity verification, merged timeline, case export bundle, AI case summary.
- 08 Device intelligence: IP/MAC history, services over time, availability and communication history added to the device panel.
- 09 AI network analyst: questions answered from data collected by all modules, citing the module; the chat assistant also receives module telemetry.

## Compatibility
- Existing database, scans, investigations and activation preserved; new tables are added automatically.

# DANET WIZ 1.0.2 — Changes

## Live alert centre
- Added explicit Start live sensor and Stop controls.
- Added a passive Scapy ARP listener that runs in a background thread and records first-seen ARP observations as durable events in SQLite.
- The live sensor does not trigger full network scans. Existing scan-based device-change, baseline and security events remain available alongside passive live observations.
- Added live sensor status, last-observation telemetry and 3-second status refresh; dashboard event data refreshes every 5 seconds.

## Natural-language command execution
- Extended DANET's intent planner with a `prepare_command` action for explicitly requested Linux/Kali/system operations.
- DANET presents the exact command and requires an operator confirmation before execution.
- Approved commands run on the DANET host as the account running the service, from the project directory, with captured stdout/stderr and a 60-second timeout.
- Approval tokens are one-use, client-bound and expire after two minutes.
- Command execution is disabled by default and requires explicit `.env` opt-in plus a trusted-client IP allowlist.
- Completed and timed-out commands are recorded in a local SQLite audit table.
- Added a blocklist for clearly destructive host-wide commands. No automatic sudo or privilege escalation is added.

## Compatibility
- Preserved the existing SQLite database and scan history.
- Existing single-device diagnostics and full-network scan actions remain separate; ordinary questions do not trigger scans.
- Version metadata updated to 1.0.2.

## Operational note
The passive live sensor requires Scapy packet-capture permissions and an active interface. On Linux, packet capture may require running the service with suitable capture permissions. The web interface remains intended for a trusted lab LAN only.


### v1.0.2 Live Alert Centre corrective patch
- Fixed launcher selection: use `.venv/bin/danet-python` when it has `CAP_NET_RAW`; the previous launcher always executed `.venv/bin/python`, so the capability-bearing copy was ignored.
- Added `setup-live-sensor.sh` to configure the dedicated interpreter without running Flask as root.
- Removed the libpcap/BPF `filter="arp"` dependency; ARP packets are filtered in Python after capture.
- Added a real `starting` state and delayed ACTIVE status until packet capture succeeds.
- Surface the exact sensor exception in the dashboard status area.
