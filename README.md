<div align="center">

<img src="static/logo.png" alt="DANET WIZ" width="260">

# DANET WIZ

**Local-first network diagnostics, asset intelligence and defensive-security assistant.**

Version 1.1.2 · Linux · Windows · Python 3.10+

</div>

---

DANET WIZ discovers the devices on a network you control, remembers them over time, assesses their exposed services, watches for changes, and lets you question all of that evidence in plain language. It runs on your own machine, keeps its data in a local SQLite database, and reports what its tools actually observed instead of guessing.

> **Authorised use only.** Use DANET WIZ on networks you own or are explicitly permitted to assess. Open ports and version matches are indicators, not proof of exploitability.

## Contents

1. [Features](#features)
2. [The nine modules](#the-nine-modules)
3. [Requirements](#requirements)
4. [Quick start](#quick-start)
5. [Activation](#activation)
6. [Configuration](#configuration)
7. [AI providers](#ai-providers)
8. [Optional integrations](#optional-integrations)
9. [Live Alert Centre and packet capture](#live-alert-centre-and-packet-capture)
10. [Command execution](#command-execution)
11. [Executables and GitHub workflow](#executables-and-github-workflow)
12. [Where data is stored](#where-data-is-stored)
13. [HTTP endpoints](#http-endpoints)
14. [Testing](#testing)
15. [Project layout](#project-layout)
16. [Security notes](#security-notes)
17. [Troubleshooting](#troubleshooting)
18. [Changelog](#changelog)
19. [License](#license)
20. [About](#about)

## Features

**Network and device intelligence**
- Discovers devices on the active private subnet using Nmap and ARP.
- Tracks IP, MAC, hostname, vendor, OS estimate and observed services per device.
- Keeps device profiles and observation history; flags first-seen devices, address changes and newly observed ports.
- Draws a gateway-centred logical topology.

**Security assessment**
- Identifies exposed services and selected configuration weaknesses.
- Correlates product and version evidence with a configurable threat feed (`data/vulnerability_feed.json`).
- Groups findings by severity with remediation guidance.
- Exports the latest persisted assessment as a PDF report.

**Investigation**
- Creates investigation records and logs operator actions.
- Analyses supplied PCAP/PCAPNG metadata with TShark.
- Runs bounded, non-destructive validation and read-only TLS/HTTP checks, restricted to targets inside the detected private subnet.

**AI conversation and voice**
- Answers questions from the latest persisted scan and from every module's telemetry.
- Asks for clarification when a target is ambiguous; ordinary questions never trigger scans.
- Reads responses aloud through browser speech synthesis, with a floating logo animation while speaking.

**Operations display**
- Black-and-yellow command centre: topology, risk index, severity telemetry, latency, correlated events, asset focus and an operations terminal.
- Chat page with keyboard focus on load; typing anywhere outside a form control goes to the chat input.

**Evidence-first design**
- Scan evidence is committed to SQLite before any AI interpretation, so a failing AI provider never loses data.
- The dashboard, chat context, security endpoint and PDF report all read from the database, not from volatile memory.

## The nine modules

| # | Module | What it does |
|---|--------|--------------|
| 01 | Network discovery | Scan history with new and missing devices (Nmap/ARP engine). |
| 02 | Traffic intelligence | Bounded TShark or tcpdump captures stored as SHA-256-hashed pcap references; protocol and pair summaries, packet and bit rates, scan-pattern notes; ntopng status and flow counters. |
| 03 | Threat detection | Ingests Suricata `eve.json` and Zeek notice/weird logs (every 15 s), correlates events to known devices and mirrors them into the Live Alert Centre; offline analysis of stored captures. |
| 04 | Network pulse | ICMP/TCP monitoring with down (3 failures), recovery and instability events and 24 h uptime. |
| 05 | Infrastructure intelligence | SNMP v1/v2c/v3 polling of uptime, interfaces, bandwidth (counter-wrap aware), CPU and memory where available. |
| 06 | Network diagnostics | MTR with a plain-language reading that separates router rate-limiting from real loss. |
| 07 | Network forensics | Evidence register with integrity verification, merged timeline, case export bundle and AI case summary. |
| 08 | Device intelligence | IP/MAC history, services over time, availability and communication history in the device panel. |
| 09 | AI network analyst | Answers questions from data collected by all modules and cites the module it used. |

Every module states clearly when its underlying tool is missing instead of failing silently.

## Requirements

| Component | Needed for |
|-----------|-----------|
| Python 3.10+ | Running from source (not needed for the prebuilt executables). |
| `nmap` | Device discovery (on Windows, install Nmap with Npcap). |
| `arp-scan` | ARP discovery (Linux only). |
| `tshark` | PCAP analysis and captures. |
| `tcpdump`, `mtr`, `snmp`, `suricata`, `zeek`, `ntopng` | Optional, enable the matching modules. |
| An AI provider key | AI chat and phrasing only. Discovery and the deterministic assessment work without it. |

Python packages (installed automatically by the launchers): `Flask`, `scapy`, `reportlab`.

Debian / Ubuntu / Kali:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip nmap arp-scan tshark
sudo apt install -y tcpdump mtr-tiny snmp suricata zeek ntopng
```

The second line is optional.

## Quick start

Pick one of three routes.

### A. Prebuilt executable (no Python needed)

Download `danet-linux-x86_64` or `danet-windows-x86_64.exe` from the project's **Releases** page, then:

```bash
chmod +x danet-linux-x86_64
./danet-linux-x86_64
./danet-linux-x86_64 --no-browser --port 5000
./danet-linux-x86_64 --version
```

On Windows, double-click `danet-windows-x86_64.exe` or run it from a terminal. See [Executables and GitHub workflow](#executables-and-github-workflow).

### B. From source, browser or app-style window

```bash
chmod +x run-desktop.sh
./run-desktop.sh
```

This creates `.venv`, installs the small dependency set, starts the server on `127.0.0.1` only, and opens your browser (as a compact app window if Chromium, Chrome, Edge or Brave is installed). Options:

| Option | Effect |
|--------|--------|
| `--port N` | Preferred port (falls back to a free one). |
| `--no-browser` | Start the server only. |
| `--window` | Try a native `pywebview` window; falls back to the browser if unavailable or the CPU lacks SSE4.2/POPCNT. |
| `--version` | Print the version and exit. |

### C. From source, LAN mode

```bash
chmod +x run.sh
./run.sh
```

| Page | Address |
|------|---------|
| Chat | `http://127.0.0.1:5000/` |
| Command centre | `http://127.0.0.1:5000/dashboard` |
| Health | `http://127.0.0.1:5000/health` |

LAN mode binds to `0.0.0.0` so a phone on the same trusted network can open `http://<host-ip>:5000/`. Set `DANET_HOST=127.0.0.1` to keep it local. HTTP is unencrypted: never port-forward it or expose it to the public internet.

A desktop launcher entry is provided in `danet.desktop`.

## Activation

On first access DANET WIZ shows an activation screen. Enter:

```text
DA-NET
```

This is an installation gate stored locally (`data/danet_activation.json`), not a user account. To reactivate, stop DANET WIZ and delete that file.

## Configuration

Settings come from environment variables or a `.env` file. Copy the template and edit it:

```bash
cp .env.example .env
```

Packaged executables read `.env` from their data folder (see [Where data is stored](#where-data-is-stored)); it is created from the template on first run. Never commit or share `.env`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `DANET_WIZ_PORT` | `5000` | HTTP port. |
| `DANET_HOST` | `0.0.0.0` (`127.0.0.1` for the desktop launcher and executables) | Bind address. |
| `DANET_HOME` | per-user folder | Writable data folder for packaged builds. |
| `GROQ_API_KEY`, `GROQ_MODEL` | model `openai/gpt-oss-120b` | Groq provider. `*_MODEL` is optional for every provider; leave it unset to follow DANET's current default. |
| `NVIDIA_API_KEY`, `OPENROUTER_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` | empty | Other AI providers. |
| `DANET_AI_TIMEOUT` | `60` | Seconds to wait for an AI provider (reasoning models can be slow). |
| `DANET_ENABLE_COMMAND_EXECUTION` | `false` | Opt in to confirmed command execution. |
| `DANET_COMMAND_CLIENTS` | `127.0.0.1,::1` | Client IPs allowed to run commands and edit provider keys. |
| `BANET_EXTRA_CIDRS` | empty | Extra private CIDR ranges to treat as in scope. |
| `BANET_THREAT_FEED_URL` | empty | Remote threat-indicator feed. |
| `DANET_SURICATA_EVE` | unset | Path to Suricata `eve.json`. |
| `DANET_SURICATA_CONFIG` | unset | Suricata config for offline analysis. |
| `DANET_ZEEK_LOGS` | unset | Zeek log directory. |
| `NTOPNG_URL`, `NTOPNG_USER`, `NTOPNG_PASSWORD`, `NTOPNG_TOKEN` | unset | ntopng access. |

`BANET_*` names are kept for compatibility with earlier BANET installations.

## AI providers

Supported: **Groq, NVIDIA NIM, OpenRouter, OpenAI and Google Gemini**.

1. Open **Settings → AI provider** in the command centre.
2. Paste a key, press **Test**, then **Use this provider**.
3. Edit model names per provider if you wish.
4. Optionally enable fallback so another configured provider is tried if the active one fails.

Default models (December 2026):

| Provider | Default model | Notes |
|----------|---------------|-------|
| Groq | `openai/gpt-oss-120b` | Reasoning model; DANET asks for low reasoning effort. |
| NVIDIA NIM | `nvidia/nemotron-3-super-120b-a12b` | Replaces the retired `meta/llama-3.3-70b-instruct` endpoint. |
| OpenRouter | `openai/gpt-6-luna` | Replaces `openai/gpt-4o-mini`. |
| OpenAI | `gpt-6-luna` | Replaces `gpt-4o-mini` (shutdown announced for 14 Jan 2027). |
| Google Gemini | `gemini-3.5-flash-lite` | Replaces `gemini-2.5-flash`, which Google retired (HTTP 404 "no longer available"). |

Model IDs change quickly, so DANET is built to survive it. Retired IDs saved by older versions are mapped to their replacement automatically, the settings screen no longer pins the default model, and if a provider answers "model not found" DANET reads that provider's `/models` list, switches to a model that exists and tells you on the **Test** button. Leave the Model field empty unless you need a specific model.

Reasoning models (gpt-oss, Gemini 3.x, GPT-6, Nemotron 3) spend part of the output budget on hidden thinking. DANET adds headroom to the token budget, requests low reasoning effort, and retries with a larger budget before reporting an empty answer. When every attempt fails, the real reason from each provider is shown, not a generic message.

Keys are stored in `data/ai_settings.json` (mode 0600), never sent back to the browser, and can only be changed from machines listed in `DANET_COMMAND_CLIENTS`. An existing `GROQ_API_KEY` in `.env` keeps working. Prompts and collected network data go to whichever provider is active.

## Optional integrations

- **Packet capture** needs privileges: a dumpcap capability, membership of the `wireshark` group, or passwordless sudo for the capture tool.
- **Suricata**: the `eve.json` file must be readable by the DANET user; set `DANET_SURICATA_EVE`.
- **Zeek**: point `DANET_ZEEK_LOGS` at the current log directory.
- **ntopng**: set `NTOPNG_URL` plus either `NTOPNG_USER`/`NTOPNG_PASSWORD` or `NTOPNG_TOKEN`.

## Live Alert Centre and packet capture

The Live Alert Centre has explicit **Start** and **Stop** controls. The live sensor listens passively on the default-route interface and records first-seen ARP observations as durable events. It does not run a subnet scan. If capture cannot start, the exact exception is shown rather than claiming the sensor is active.

Do **not** start the web application with `sudo`. Instead, after `./run.sh` has created the virtual environment:

```bash
./setup-live-sensor.sh
./run.sh
```

`setup-live-sensor.sh` copies the interpreter to `.venv/bin/danet-python` and grants only `CAP_NET_RAW` to that copy; the launchers use it automatically when the capability is present. `CAP_NET_RAW` is a meaningful privilege, so keep the service on a trusted lab LAN.

## Command execution

Disabled by default. When enabled, DANET can prepare a Linux or system command from a natural-language request:

1. It shows the exact command and waits for your confirmation.
2. Approval tokens are single-use, bound to the requesting client and expire after two minutes.
3. The command runs as the account running DANET (no automatic `sudo`), from the project directory, with a 60-second timeout and captured output.
4. Every completed or timed-out command is written to a local SQLite audit table.
5. Clearly destructive host-wide commands are blocked.

Enable it in `.env`, then restart:

```env
DANET_ENABLE_COMMAND_EXECUTION=1
DANET_COMMAND_CLIENTS=127.0.0.1,::1,192.168.1.25
```

Replace `192.168.1.25` with the trusted computer or phone you browse from.

## Executables and GitHub workflow

DANET WIZ can be packaged into a single-file executable with PyInstaller. The target machine needs no Python, Qt or pip. `nmap`, `arp-scan`, `tshark` and the other external tools are still used when installed.

### Build locally

Linux:

```bash
./build-exe.sh
./build-exe.sh --with-scapy
./dist/danet
```

Any platform (Linux or Windows):

```bash
pip install flask reportlab pyinstaller
python build_exe.py
python smoke_test_exe.py dist/danet
```

`smoke_test_exe.py` starts the executable headless, checks `/health`, activates it, requests the dashboard, chat page, static assets and `/api/dashboard`, then stops it. On Windows, use `dist\danet.exe`.

> The default build excludes Scapy to stay small, so the passive live ARP sensor is not included. Build with `--with-scapy` (and `pip install scapy`) when you need it, or run from source.

### Automated releases

The workflow in `.github/workflows/release.yml` builds, tests and publishes both executables.

| Trigger | Result |
|---------|--------|
| Push a tag matching `v*` | Test, build, smoke-test, then publish a GitHub Release with the executables and checksums. |
| Manual run (Actions tab → *Run workflow*) | Test and build; files are kept as build artifacts, no Release. |
| Pull request to `main` | Test and build as a check; no Release. |

Pipeline stages:

1. **test**: installs `flask reportlab pytest` on Ubuntu 22.04 and runs `pytest tests`.
2. **build**: runs in parallel on `ubuntu-22.04` and `windows-latest`. Each job runs `python build_exe.py`, smoke-tests the result, names it, writes a SHA-256 checksum and uploads both files as an artifact. On Linux the file is marked executable (`chmod +x`) before upload.
3. **release** (tags only): downloads all artifacts, restores the executable bit on the Linux binary (artifact transfer drops file modes) and attaches everything to the GitHub Release with generated notes.

Published assets:

| File | Platform |
|------|----------|
| `danet-linux-x86_64` | Linux x86-64 (built on Ubuntu 22.04, needs glibc 2.35 or newer) |
| `danet-linux-x86_64.sha256` | Checksum |
| `danet-windows-x86_64.exe` | Windows x86-64 |
| `danet-windows-x86_64.exe.sha256` | Checksum |

To cut a release:

```bash
git add -A
git commit -m "release 1.1.2"
git tag v1.1.2
git push origin main v1.1.2
```

Keep the `VERSION` file in step with the tag, and update `RELEASE_NOTES.md` (the workflow publishes it as the release description). The version shown in the app, `/health` and the CI smoke test all come from `VERSION`.

### Using a downloaded executable

```bash
sha256sum -c danet-linux-x86_64.sha256
chmod +x danet-linux-x86_64
./danet-linux-x86_64
```

A Linux binary downloaded from the Actions **Artifacts** list (rather than a Release) arrives inside a zip that does not preserve permissions, so run `chmod +x` yourself. On Windows, `certutil -hashfile danet-windows-x86_64.exe SHA256` prints the hash to compare with the `.sha256` file. The executable is unsigned, so SmartScreen may warn: choose **More info → Run anyway**.

### Keeping scripts executable in Git

The launchers and tools must keep their executable bit when committed:

```bash
git update-index --chmod=+x run.sh run-desktop.sh build-exe.sh setup-live-sensor.sh banet-full-test.sh
git update-index --chmod=+x desktop.py build_exe.py smoke_test_exe.py banet_full_test.py
```

`dist/`, `build/`, `.venv-build/` and `*.spec` are git-ignored, so build output is never committed.

## Where data is stored

| How you run it | Data folder |
|----------------|-------------|
| From source | `data/` inside the project folder |
| Executable, Linux | `~/.local/share/danet` (or `$XDG_DATA_HOME/danet`) |
| Executable, Windows | `%APPDATA%\DANET` |
| Any | Override with `DANET_HOME` |

Key files in `data/`:

| File | Content |
|------|---------|
| `banet.sqlite3` | Scans, devices, events, investigations, evidence and the command audit table. The legacy name is kept for compatibility. |
| `danet_activation.json` | Local activation marker. |
| `ai_settings.json` | AI provider keys and models (mode 0600). |
| `vulnerability_feed.json` | Bundled threat indicators. |
| `captures/`, `forensics/` | Stored captures and case evidence. |

Back up the database before replacing an installation, and do not delete `data/` during an upgrade. Existing databases are upgraded automatically.

### How a scan is saved

1. Discover the network and collect telemetry.
2. Run the deterministic security assessment (on failure the scan is kept with a recorded limitation).
3. Commit raw scan data and assessment JSON to SQLite.
4. Update device profiles, observations, baselines and events.
5. Run AI diagnosis and attach its explanation to the saved scan.

## HTTP endpoints

Pages and health:

| Route | Purpose |
|-------|---------|
| `GET /` | Chat page |
| `GET /dashboard` | Command centre |
| `GET /health` | Health check |
| `GET, POST /activate` | Activation |

Scanning and chat:

| Route | Purpose |
|-------|---------|
| `GET /scan` | Run a network scan |
| `POST /cancel` | Cancel a running scan |
| `POST /chat` | AI conversation |
| `GET /sniff`, `/tshark`, `/bettercap`, `/snort` | Capture and sensor tools |
| `GET /api/botscan`, `/boltscan` | Optional host scan tool |

Data and operations:

| Route | Purpose |
|-------|---------|
| `GET /api/dashboard` | Dashboard data from the latest persisted scan |
| `GET /api/security` | Latest security assessment |
| `GET /api/device/<key>` | Device profile |
| `GET /api/integrations` | Detected tools and integrations |
| `POST /api/events/<id>` | Update an event |
| `POST /api/investigations` | Create an investigation |
| `POST /api/investigations/<id>` | Update status and log an action |
| `POST /api/investigations/<id>/verify` | Re-check the linked finding against the latest scan |
| `POST /api/pcap` | Analyse a PCAP/PCAPNG |
| `POST /api/exploit/validate` | Bounded in-scope validation |
| `POST /api/tls-audit` | Read-only TLS/HTTP audit |
| `GET /api/report.pdf` | PDF report |
| `POST /api/threat-feed/refresh` | Refresh the threat feed |
| `GET /api/monitor/status`, `POST /api/monitor/start`, `POST /api/monitor/stop` | Live sensor |
| `POST /api/commands/execute` | Run a confirmed command |

Settings and module endpoints (registered by the `danet_modules` package):

| Route | Purpose |
|-------|---------|
| `GET, POST /api/ai/settings`, `POST /api/ai/test` | AI provider settings and connection test |
| `GET /api/m/tools` | Availability of external tools |
| `/api/m/discovery`, `/traffic`, `/threats`, `/pulse`, `/infra`, `/diagnostics`, `/forensics` | Modules 01 to 07 (data, capture, ingest, targets, MTR, evidence) |
| `GET /api/m/device/<key>` | Module 08 device intelligence |
| `POST /api/m/analyst/ask`, `POST /api/m/analyst/summary/<id>` | Module 09 AI analyst |

## Testing

```bash
pip install pytest flask reportlab
python -m pytest tests -q
```

The suite (84 tests) covers the scanner, scope rules, device intelligence, security assessment, TLS audit, exploit lab, AI providers, module logic, scan persistence and regressions. Live scanning depends on the host's installed tools, permissions and real LAN, so it is exercised manually with `./banet-full-test.sh`.

## Project layout

```text
DANET/
├── app.py                  Flask application and routes
├── desktop.py              Launcher: server + browser/app window, executable entry point
├── main.py                 Command-line scan and diagnosis
├── scanner.py              Network discovery and telemetry
├── scope.py                Private-subnet scope rules
├── security_assessment.py  Deterministic findings and severity
├── intelligence.py         Device profiles, baselines, events
├── diagnoser.py            AI diagnosis of scan results
├── ai_providers.py         Provider settings and stdlib HTTP client
├── exploit_lab.py          Bounded in-scope validation checks
├── tls_audit.py            Read-only TLS/HTTP audit
├── paths.py                Source and frozen-executable paths
├── danet_modules/          The nine modules
├── templates/              activate, index (chat), dashboard
├── static/                 CSS, JS, logo.png, audio/
├── data/                   Threat feed and local runtime data
├── tests/                  pytest suite
├── build_exe.py            PyInstaller build (Linux and Windows)
├── smoke_test_exe.py       Executable smoke test
├── build-exe.sh            Local Linux build helper
├── run.sh                  LAN-mode launcher
├── run-desktop.sh          Local launcher (browser / app window)
├── setup-live-sensor.sh    Grants CAP_NET_RAW to a dedicated interpreter
├── banet-full-test.sh      Full live integration test
├── danet.desktop           Linux desktop entry
├── .github/workflows/      release.yml
├── .env.example            Configuration template
├── requirements.txt
├── VERSION
├── CHANGELOG.md
├── LICENSE
└── kan_logo.png
```

## Security notes

- The service is for a **trusted lab LAN**. It has no TLS and no user accounts. Do not expose it to the internet.
- Validation and TLS checks refuse targets outside the detected private subnet.
- API keys never leave the host except in requests to the provider you selected, and are never returned to the browser.
- Command execution is opt-in, confirmed per command, client-restricted, time-limited and audited.
- Treat the data folder as sensitive: it contains network inventory, captures and keys.

## Troubleshooting

| Symptom | Likely cause and fix |
|---------|---------------------|
| `Permission denied` running the Linux binary | Run `chmod +x danet-linux-x86_64`. |
| Desktop window aborts with "Incompatible processor" | Older CPU without SSE4.2/POPCNT cannot run Qt WebEngine. Use the default browser launcher; `--window` falls back automatically. |
| Scan finds zero devices | Install `nmap` and `arp-scan` (Windows: Nmap with Npcap). Without root or passwordless `sudo`, DANET falls back to unprivileged TCP scanning. |
| Live sensor reports `PermissionError` | Run `./setup-live-sensor.sh`, restart with `./run.sh`. Executables built without `--with-scapy` do not include the sensor. |
| A module shows "unavailable" | Its external tool is not installed; install it from [Requirements](#requirements). |
| Chat says no AI provider | Add a key in **Settings → AI provider** or `.env`. |
| HTTP 404 "model … is no longer available" | The provider retired that model. Clear the Model field (1.1.2 also repairs this itself) or pick a current one. |
| Test button / chat returns an empty response | Usually a reasoning model that ran out of tokens. Fixed in 1.1.2; if it still happens, the message now names the provider and finish reason. Try a non-reasoning model or raise `DANET_AI_TIMEOUT`. |
| "TLS certificate verification failed" | Check the system clock, antivirus "HTTPS scanning" and any corporate proxy. Set `SSL_CERT_FILE` to your organisation's CA bundle if needed. `danet --selftest-tls` shows how many CA certificates were loaded. |
| `HTTP 401/403` from a provider | The key was rejected: re-paste it (Windows: avoid trailing spaces/quotes). |
| `HTTP 429` from a provider | Rate limit or quota; wait, check billing, or enable fallback. |
| Windows SmartScreen warning | The executable is unsigned: **More info → Run anyway**. |
| Port already in use | Pass `--port N` or set `DANET_WIZ_PORT`. |

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for the full release history.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Kan Technologies. The software is provided as is, without warranty; you are responsible for using it only on networks you are authorised to assess.

## About

DANET WIZ is designed, built and maintained by Kan Technologies.

---

<div align="center">

<img src="kan_logo.png" alt="Kan Technologies" width="140">

### Developed by Kan Technologies

DANET WIZ · Network intelligence you can trust

</div>
