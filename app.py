import os
import re
import json
import uuid
import ipaddress
import threading
import queue
import sqlite3
import chatstore
import hashlib
import secrets
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from flask import Flask, Response, render_template, request, jsonify, abort, redirect
from paths import home_dir, data_dir, resource_dir


def _load_local_env():
    env_file = home_dir() / ".env"
    try:
        for raw in env_file.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if key and key.replace("_", "").isalnum() and key not in os.environ:
                if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                    value = value[1:-1]
                os.environ[key] = value
    except OSError:
        pass

_load_local_env()

from scanner import (
    scan_network, sniff_scapy, tshark_fields,
    bettercap_lan, snort_alerts, boltscan_host,
)
import ai_providers
from diagnoser import diagnose, GROQ_MODEL, _client
from security_assessment import assess_network
from scope import local_network
from intelligence import init_intelligence_db, record_scan, dashboard_snapshot, create_investigation, update_investigation, risk_score

app = Flask(__name__, template_folder=str(resource_dir() / "templates"),
            static_folder=str(resource_dir() / "static"))
BASE_DIR = home_dir()
DATA_DIR = data_dir()
try:
    DATA_DIR.chmod(0o700)
except OSError:
    pass
app.config.update(MAX_CONTENT_LENGTH=26 * 1024 * 1024)

DB_FILE = DATA_DIR / "banet.sqlite3"
ACTIVATION_FILE = DATA_DIR / "danet_activation.json"
ACTIVATION_KEY_HASH = hashlib.sha256(b"DA-NET").hexdigest()


def app_version():
    try:
        return (resource_dir() / "VERSION").read_text(encoding="utf-8").strip() or "1.1.2"
    except OSError:
        return "1.1.2"


APP_VERSION = app_version()


def is_activated():
    try:
        record = json.loads(ACTIVATION_FILE.read_text(encoding="utf-8"))
        return secrets.compare_digest(str(record.get("key_hash", "")), ACTIVATION_KEY_HASH)
    except (OSError, ValueError, TypeError):
        return False


def init_db():
    with sqlite3.connect(DB_FILE) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            data_json TEXT NOT NULL,
            diagnosis_json TEXT NOT NULL,
            security_json TEXT NOT NULL
        )""")
        rows = db.execute(
            "SELECT id, created_at, data_json, diagnosis_json, security_json FROM scans ORDER BY id DESC LIMIT 100"
        ).fetchall()
    SCAN_HISTORY.clear()
    for scan_id, created_at, data_json, diagnosis_json, security_json in reversed(rows):
        SCAN_HISTORY.append({
            "id": scan_id,
            "created_at": created_at,
            "data": json.loads(data_json),
            "result": json.loads(diagnosis_json),
            "security": json.loads(security_json)
        })


def save_scan(data, diagnosis=None, security=None):
    with sqlite3.connect(DB_FILE, timeout=20) as db:
        cur = db.execute(
            "INSERT INTO scans(data_json, diagnosis_json, security_json) VALUES(?,?,?)",
            (json.dumps(data, default=str), json.dumps(diagnosis or {"status": "analysis_pending"}),
             json.dumps(security or {}, default=str))
        )
        scan_id = cur.lastrowid
        db.execute("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT 100)")
    try:
        DB_FILE.chmod(0o600)
    except OSError:
        pass
    return scan_id


def update_scan_analysis(scan_id, diagnosis, security=None):
    with sqlite3.connect(DB_FILE, timeout=20) as db:
        if security is None:
            db.execute("UPDATE scans SET diagnosis_json=? WHERE id=?",
                       (json.dumps(diagnosis or {}, default=str), scan_id))
        else:
            db.execute("UPDATE scans SET diagnosis_json=?, security_json=? WHERE id=?",
                       (json.dumps(diagnosis or {}, default=str),
                        json.dumps(security or {}, default=str), scan_id))


ALLOWED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]


@app.before_request
def lan_only():
    remote = request.remote_addr
    try:
        ip = ipaddress.ip_address(remote)
    except (ValueError, TypeError):
        abort(403)
    if ip.version == 6 and getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if ip.version == 6 and ip.is_loopback:
        return
    if not any(ip in net for net in ALLOWED_NETWORKS):
        abort(403)


@app.before_request
def activation_required():
    if request.path == "/activate" or request.path == "/health" or request.path.startswith("/static/"):
        return
    if not is_activated():
        return redirect("/activate")


SCAN_HISTORY = []
CANCELLED = set()
LOCK = threading.Lock()
HISTORY_MAX = 100



PENDING_COMMANDS = {}
PENDING_LOCK = threading.Lock()
MONITOR = {"running": False, "starting": False, "started_at": None, "last_packet_at": None, "interface": None, "error": None}
MONITOR_LOCK = threading.Lock()
MONITOR_STOP = threading.Event()
MONITOR_THREAD = None

def req_json():
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def sse(payload):
    return f"data: {json.dumps(payload)}\n\n"


def client_key():
    addr = request.remote_addr or "anon"
    return addr[7:] if addr.startswith("::ffff:") else addr


def sanitize_for_llm(data):
    s = json.dumps(data)
    s = re.sub(r'\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b', '[MAC]', s)
    s = re.sub(r'\b192\.168\.\d+\.\d+\b', '[LAN_IP]', s)
    s = re.sub(r'\b10\.\d+\.\d+\.\d+\b', '[LAN_IP]', s)
    s = re.sub(r'\b172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+\b', '[LAN_IP]', s)
    return json.loads(s)


def get_history(tok):
    return chatstore.history(DB_FILE, tok, 10)


def push_history(tok, role, content):
    chatstore.add(DB_FILE, tok, role, content)


def history_text(tok, n=6):
    h = get_history(tok)[-n:]
    if not h:
        return ""
    return "\n".join(f"{m['role']}: {m['content']}" for m in h) + "\n\n"


def summarize(data):
    lan = data.get("lan", {})
    devices = lan.get("devices", [])
    return {
        "gateway_ping_ms": data.get("gateway", {}).get("ping_ms"),
        "internet_ping_ms": data.get("internet", {}).get("ping_ms"),
        "dns_system_ms": data.get("dns", {}).get("system_ms"),
        "dns_cloudflare_ms": data.get("dns", {}).get("cloudflare_ms"),
        "devices_online": lan.get("devices_online"),
        "devices": [
            {
                "device_index": i + 1,
                "vendor": d.get("vendor"),
                "os_guess": d.get("os_guess"),
                "ports": [p["port"] for p in d.get("ports", [])][:10],
            }
            for i, d in enumerate(devices[:25])
        ],
    }


def call_model(prompt, max_tokens=700):
    try:
        text, _provider = ai_providers.complete(prompt, temperature=0.2, max_tokens=max_tokens)
        return text
    except Exception as exc:
        app.logger.error("AI provider request failed (%s): %s", ai_providers.active_provider(), exc)
        return None


def ai_failure_reason():
    """Short, key-free reason for the last AI failure, shown to the operator."""
    reason = ai_providers.last_error()
    return f" Reason: {reason[:300]}" if reason else ""


def _chat_context():

    scans = []
    try:
        with sqlite3.connect(DB_FILE, timeout=15) as db:
            rows = db.execute(
                "SELECT id,created_at,data_json,diagnosis_json,security_json FROM scans ORDER BY id DESC LIMIT 2"
            ).fetchall()
        for scan_id, created_at, data_json, diagnosis_json, security_json in reversed(rows):
            scans.append({"id": scan_id, "created_at": created_at,
                          "data": json.loads(data_json or "{}"),
                          "result": json.loads(diagnosis_json or "{}"),
                          "security": json.loads(security_json or "{}")})
    except (sqlite3.Error, json.JSONDecodeError):
        app.logger.exception("Could not load persistent scan context")
    if not scans:
        with LOCK:
            scans = list(SCAN_HISTORY)
    if not scans:
        return {"scan_available": False, "message": "No completed scan is available."}

    current = scans[-1]
    previous = scans[-2] if len(scans) > 1 else None
    data = current.get("data") or {}
    lan = data.get("lan") or {}
    devices = lan.get("devices") or []


    inventory = []
    for device in devices[:15]:
        ports = []
        for port in (device.get("ports") or [])[:8]:
            if isinstance(port, dict):
                ports.append({
                    "port": port.get("port"),
                    "proto": port.get("proto"),
                    "service": port.get("service"),
                    "state": port.get("state"),
                })
            else:
                ports.append(port)
        inventory.append({
            "ip": device.get("ip"),
            "mac": device.get("mac"),
            "vendor": device.get("vendor"),
            "hostname": device.get("hostname"),
            "os_guess": device.get("os_guess"),
            "ports": ports,
            "smbv1_supported": device.get("smbv1_supported"),
        })

    context = {
        "scan_available": True,
        "scan_time": current.get("created_at"),
        "gateway": data.get("gateway"),
        "internet": data.get("internet"),
        "dns": data.get("dns"),
        "lan": {
            "subnet": lan.get("subnet"),
            "devices_online": lan.get("devices_online"),
            "devices": inventory,
        },
        "diagnosis": current.get("result"),
        "security_assessment": {
            "finding_count": (current.get("security") or {}).get("finding_count", 0),
            "severity_counts": (current.get("security") or {}).get("severity_counts", {}),
            "findings": [
                {
                    "title": f.get("title"),
                    "severity": f.get("severity"),
                    "ip": f.get("ip"),
                    "evidence": str(f.get("evidence") or "")[:240],
                }
                for f in ((current.get("security") or {}).get("findings") or [])[:12]
            ],
        },
    }
    if previous:
        prev_data = previous.get("data") or {}
        prev_lan = prev_data.get("lan") or {}
        context["previous_scan"] = {
            "scan_time": previous.get("created_at"),
            "gateway_ping_ms": (prev_data.get("gateway") or {}).get("ping_ms"),
            "internet_ping_ms": (prev_data.get("internet") or {}).get("ping_ms"),
            "dns_system_ms": (prev_data.get("dns") or {}).get("system_ms"),
            "devices_online": prev_lan.get("devices_online"),
            "diagnosis": (previous.get("result") or {}).get("conclusion"),
        }
    return context


def _run_requested_tool(plan):
    tool = plan.get("tool")
    args = plan.get("arguments") or {}
    if tool == "snort_alerts":
        return snort_alerts()
    if tool == "bettercap_lan":
        return bettercap_lan()
    if tool == "sniff_scapy":
        count = max(1, min(int(args.get("count", 20)), 100))
        return sniff_scapy(bpf=str(args.get("bpf", ""))[:200], count=count)
    if tool == "tshark_fields":
        fields = args.get("fields")
        if not isinstance(fields, list):
            fields = None
        return tshark_fields(bpf=str(args.get("bpf", ""))[:200], fields=fields)
    if tool == "boltscan_host":
        target = str(args.get("ip", "")).strip()
        iface, primary = local_network()
        from scope import assert_target_allowed
        assert_target_allowed(target, primary)
        return boltscan_host(target)
    return {"error": "The requested diagnostic tool is not available."}


def _monitor_event(mac, ip, iface):
    from intelligence import connect
    from datetime import datetime, timezone
    ts = datetime.now(timezone.utc).isoformat()
    key = (mac or ip or "unknown").lower()
    with connect(DB_FILE) as db:
        db.execute("CREATE TABLE IF NOT EXISTS live_monitor_seen (mac TEXT PRIMARY KEY, first_seen TEXT NOT NULL, ip TEXT)")
        known = db.execute("SELECT 1 FROM device_profiles WHERE lower(COALESCE(mac,''))=? OR lower(COALESCE(ip,''))=? LIMIT 1", (key, ip.lower())).fetchone()
        cur = db.execute("INSERT OR IGNORE INTO live_monitor_seen(mac,first_seen,ip) VALUES(?,?,?)", (key, ts, ip))
        if cur.rowcount and not known:
            db.execute("""INSERT INTO network_events(created_at,severity,event_type,title,description,device_key,ip,evidence_json)
                VALUES(?,?,?,?,?,?,?,?)""", (ts, "info", "live_arp_observation", "New ARP device observed by live sensor",
                f"Passive ARP monitoring observed {ip or 'an unknown IP'} from MAC {mac or 'unknown'} on {iface}.", key, ip,
                json.dumps({"mac": mac, "ip": ip, "interface": iface, "source": "passive_live_monitor"})))


def _live_monitor_worker():
    iface = None
    try:
        from scapy.all import sniff, ARP
        from scanner import get_default_iface
        iface = get_default_iface()
        if not iface:
            raise RuntimeError("No active network interface was detected. Check `ip -4 route show default`.")

        with MONITOR_LOCK:
            MONITOR.update(interface=iface, starting=True, running=False, error=None)

        first_capture = True
        while not MONITOR_STOP.is_set():
            def observe(pkt):
                if ARP in pkt and int(pkt[ARP].op) in (1, 2):
                    mac = str(pkt[ARP].hwsrc or "").lower()
                    ip = str(pkt[ARP].psrc or "")
                    if mac and ip and ip != "0.0.0.0":
                        _monitor_event(mac, ip, iface)
                        with MONITOR_LOCK:
                            MONITOR["last_packet_at"] = datetime.now().astimezone().isoformat()


            sniff(iface=iface, timeout=2, store=False, prn=observe,
                  lfilter=lambda pkt: ARP in pkt)
            if first_capture:
                with MONITOR_LOCK:
                    MONITOR.update(running=True, starting=False,
                                   started_at=datetime.now().astimezone().isoformat(), error=None)
                first_capture = False

    except Exception as exc:
        with MONITOR_LOCK:
            MONITOR.update(running=False, starting=False,
                           error=f"{type(exc).__name__}: {exc}")
    finally:
        with MONITOR_LOCK:
            MONITOR["running"] = False
            MONITOR["starting"] = False


def _start_live_monitor():
    global MONITOR_THREAD
    with MONITOR_LOCK:
        if MONITOR.get("running") or MONITOR.get("starting") or (MONITOR_THREAD and MONITOR_THREAD.is_alive()):
            return False
        MONITOR_STOP.clear()
        MONITOR.update(running=False, starting=True, started_at=None,
                       last_packet_at=None, interface=None, error=None)
        MONITOR_THREAD = threading.Thread(target=_live_monitor_worker, daemon=True, name="danet-live-alert-sensor")
        MONITOR_THREAD.start()
        return True


@app.route("/api/monitor/status")
def api_monitor_status():
    with MONITOR_LOCK:
        return jsonify(dict(MONITOR))


@app.route("/api/monitor/start", methods=["POST"])
def api_monitor_start():
    started = _start_live_monitor()
    with MONITOR_LOCK:
        state = dict(MONITOR)


    return jsonify({"ok": True, "started": started, "monitor": state,
                    "message": "Opening passive ARP capture on the default interface. No full network scan will run."})


@app.route("/api/monitor/stop", methods=["POST"])
def api_monitor_stop():
    MONITOR_STOP.set()
    with MONITOR_LOCK:
        if not MONITOR.get("running") and not MONITOR.get("starting"):
            return jsonify({"ok": True, "message": "Live sensor is already stopped."})
    return jsonify({"ok": True, "message": "Live sensor stop requested."})


@app.route("/api/commands/execute", methods=["POST"])
def api_execute_command():
    body = request.get_json(silent=True) or {}
    token = str(body.get("token") or "")
    if os.environ.get("DANET_ENABLE_COMMAND_EXECUTION", "0").strip() != "1":
        return jsonify({"ok": False, "error": "Command execution is disabled. Set DANET_ENABLE_COMMAND_EXECUTION=1 and restart DANET."}), 403
    allowed_clients = {x.strip() for x in os.environ.get("DANET_COMMAND_CLIENTS", "127.0.0.1,::1").split(",") if x.strip()}
    if client_key() not in allowed_clients:
        return jsonify({"ok": False, "error": "This client is not in DANET_COMMAND_CLIENTS. Add its trusted LAN IP and restart DANET."}), 403
    with PENDING_LOCK:
        pending = PENDING_COMMANDS.pop(token, None)
    if not pending or pending.get("client") != client_key() or pending.get("expires", 0) < time.time():
        return jsonify({"ok": False, "error": "Command approval expired or does not belong to this client. Ask DANET to prepare it again."}), 403
    command = pending["command"]

    blocked = [r"(^|[;&|]\s*)rm\s+-[^\n]*\s/(?:\s|$)", r"\bmkfs(?:\.|\s)", r"\bdd\s+if=", r"\b(shutdown|poweroff|reboot)\b", r">\s*/dev/(?:sd|nvme)"]
    if any(re.search(pattern, command, re.I) for pattern in blocked):
        return jsonify({"ok": False, "error": "This command is blocked because it can destroy data or disrupt the host."}), 400
    try:


        bash = shutil.which("bash") or "/bin/bash"
        syntax = subprocess.run([bash, "-n", "-c", command], cwd=str(BASE_DIR),
                                capture_output=True, text=True, timeout=10,
                                check=False, env={**os.environ, "TERM": "dumb"})
        if syntax.returncode != 0:
            detail = (syntax.stderr or syntax.stdout or "Bash could not parse this command.").strip()
            with sqlite3.connect(DB_FILE, timeout=15) as db:
                db.execute("CREATE TABLE IF NOT EXISTS command_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, client_ip TEXT, command TEXT NOT NULL, returncode INTEGER, output_excerpt TEXT, status TEXT NOT NULL)")
                db.execute("INSERT INTO command_audit(created_at,client_ip,command,returncode,output_excerpt,status) VALUES(?,?,?,?,?,?)", (datetime.now().astimezone().isoformat(), client_key(), command, syntax.returncode, detail[-3000:], "syntax_error"))
            return jsonify({"ok": False, "executed": False, "returncode": syntax.returncode,
                            "command": command, "output": detail,
                            "error": "Command syntax is invalid. DANET did not execute it. Review the command in the approval window and correct its quoting or ask DANET to prepare it again."}), 400

        completed = subprocess.run([bash, "-c", command], cwd=str(BASE_DIR), capture_output=True, text=True,
                                   timeout=60, check=False, env={**os.environ, "TERM": "dumb"})
        output = (completed.stdout or "") + ("\n[stderr]\n" + completed.stderr if completed.stderr else "")
        output = output.strip()[-14000:] or "(command completed with no output)"
        status = "completed" if completed.returncode == 0 else "nonzero_exit"
        with sqlite3.connect(DB_FILE, timeout=15) as db:
            db.execute("CREATE TABLE IF NOT EXISTS command_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, client_ip TEXT, command TEXT NOT NULL, returncode INTEGER, output_excerpt TEXT, status TEXT NOT NULL)")
            db.execute("INSERT INTO command_audit(created_at,client_ip,command,returncode,output_excerpt,status) VALUES(?,?,?,?,?,?)", (datetime.now().astimezone().isoformat(), client_key(), command, completed.returncode, output[-3000:], status))
        return jsonify({"ok": completed.returncode == 0, "executed": True, "returncode": completed.returncode, "command": command, "output": output,
                        "message": "Executed as the DANET server account; no privilege escalation was added."})
    except subprocess.TimeoutExpired as exc:
        partial = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        with sqlite3.connect(DB_FILE, timeout=15) as db:
            db.execute("CREATE TABLE IF NOT EXISTS command_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, client_ip TEXT, command TEXT NOT NULL, returncode INTEGER, output_excerpt TEXT, status TEXT NOT NULL)")
            db.execute("INSERT INTO command_audit(created_at,client_ip,command,returncode,output_excerpt,status) VALUES(?,?,?,?,?,?)", (datetime.now().astimezone().isoformat(), client_key(), command, None, partial[-3000:], "timeout"))
        return jsonify({"ok": False, "error": "Command timed out after 60 seconds.", "output": partial[-5000:]}), 408
    except Exception as exc:
        app.logger.exception("Approved command execution failed")
        return jsonify({"ok": False, "error": f"Execution failed: {type(exc).__name__}: {exc}"}), 500


@app.route("/health")
def health():

    return {"ok": True, "service": "DANET WIZ", "version": APP_VERSION, "database": DB_FILE.exists(),
            "ai_provider": ai_providers.active_provider(),
            "ai_configured": bool(ai_providers.api_key(ai_providers.active_provider())),
            "groq_configured": bool(ai_providers.api_key("groq"))}


@app.route("/activate", methods=["GET", "POST"])
def activate():
    if is_activated():
        return redirect("/dashboard")
    error = None
    if request.method == "POST":
        supplied = str(request.form.get("activation_key") or "").strip()
        supplied_hash = hashlib.sha256(supplied.encode("utf-8")).hexdigest()
        if secrets.compare_digest(supplied_hash, ACTIVATION_KEY_HASH):
            ACTIVATION_FILE.write_text(json.dumps({
                "key_hash": ACTIVATION_KEY_HASH,
                "activated_at": datetime.now().astimezone().isoformat(),
                "product": "DANET WIZ",
                "version": APP_VERSION
            }), encoding="utf-8")
            try:
                ACTIVATION_FILE.chmod(0o600)
            except OSError:
                pass
            return redirect("/dashboard")
        error = "Invalid activation key. Check the key and try again."
    return render_template("activate.html", error=error, version=APP_VERSION)


@app.route("/")
def index():
    return render_template("index.html", model=ai_providers.active_model(), version=APP_VERSION)


@app.route("/scan")
def scan():
    scan_id = uuid.uuid4().hex[:8]
    out_q = queue.Queue()

    def cancelled():
        with LOCK:
            return scan_id in CANCELLED

    def worker():
        try:
            out_q.put({"type": "log", "msg": "DANET WIZ: starting scan"})
            data = scan_network(
                log=lambda m: out_q.put({"type": "log", "msg": m}),
                on_device=lambda _d: out_q.put({"type": "device"}),
                should_stop=cancelled,
            )
            if isinstance(data, dict) and data.get("cancelled"):
                out_q.put({"type": "cancelled"})
                return
            try:
                security = assess_network(data)
            except Exception as assessment_error:
                app.logger.exception("Security assessment failed after network discovery")
                security = {"finding_count": 0, "severity_counts": {},
                            "findings": [],
                            "limitations": [f"Security assessment failed: {type(assessment_error).__name__}"]}
            data["security_assessment"] = security
            out_q.put({"type": "log", "msg": f"security assessment complete: {security.get('finding_count', 0)} finding(s)"})


            scan_row_id = save_scan(data, {"status": "analysis_pending"}, security)
            scan_created = datetime.now().astimezone().isoformat()
            with LOCK:
                SCAN_HISTORY.append({"id": scan_row_id, "created_at": scan_created,
                                     "data": data, "result": {"status": "analysis_pending"},
                                     "security": security})
                if len(SCAN_HISTORY) > 100:
                    del SCAN_HISTORY[:-100]
            out_q.put({"type": "log", "msg": f"scan evidence saved to database (record {scan_row_id})"})

            try:
                intelligence_result = record_scan(DB_FILE, data, security, scan_id=scan_row_id)
                out_q.put({"type": "log", "msg": f"device intelligence saved: {intelligence_result['device_count']} devices; {intelligence_result['new_or_changed_events']} events"})
            except Exception as intel_error:
                app.logger.exception("Device intelligence persistence failed")
                out_q.put({"type": "log", "msg": f"device profile update failed: {type(intel_error).__name__}: {intel_error}"})

            out_q.put({"type": "data", "data": data})
            try:
                result = diagnose(data, log=lambda m: out_q.put({"type": "log", "msg": m}))
            except Exception as diagnosis_error:
                app.logger.exception("AI diagnosis failed after scan was saved")
                result = {"key": "saved", "conclusion": "Scan evidence was saved; AI interpretation failed.",
                          "sentence": "The network scan was saved successfully, but the AI explanation could not be completed."}
            update_scan_analysis(scan_row_id, result)
            with LOCK:
                for item in reversed(SCAN_HISTORY):
                    if item.get("id") == scan_row_id:
                        item["result"] = result
                        break
            out_q.put({"type": "result", **result})
        except Exception as e:
            out_q.put({"type": "log", "msg": f"error: {e}"})
        finally:
            with LOCK:
                CANCELLED.discard(scan_id)
            out_q.put({"type": "done"})

    def gen():
        yield sse({"type": "start", "id": scan_id})
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        while True:
            try:
                ev = out_q.get(timeout=0.5)
            except queue.Empty:
                if not t.is_alive():
                    break
                continue
            yield sse(ev)
            if ev.get("type") == "done":
                break

    return Response(gen(), mimetype="text/event-stream")


@app.route("/cancel", methods=["POST"])
def cancel():
    sid = req_json().get("id")
    if sid:
        with LOCK:
            CANCELLED.add(sid)
        return {"ok": True}
    return {"ok": False}


@app.route("/sniff")
def sniff_route():
    try:
        count = max(1, min(int(request.args.get("count", "20")), 200))
    except ValueError:
        return {"error": "count must be a whole number"}, 400
    return jsonify(sniff_scapy(bpf=request.args.get("bpf", "")[:200], count=count, log=print))


@app.route("/tshark")
def tshark_route():
    fields = request.args.get("fields")
    return jsonify(tshark_fields(
        bpf=request.args.get("bpf", ""),
        fields=fields.split(",") if fields else None,
        log=print,
    ))


@app.route("/bettercap")
def bettercap_route():
    return jsonify(bettercap_lan(log=print))


@app.route("/snort")
def snort_route():
    return jsonify(snort_alerts(log=print))


@app.route("/api/botscan")
def botscan_api_alias():
    ip = request.args.get("ip", "").strip()
    if not ip:
        return {"ok": False, "error": "Provide ?ip=<private-lab-ip>."}, 400
    try:
        iface, primary = local_network()
        from scope import assert_target_allowed
        assert_target_allowed(ip, primary)
        return jsonify({"ok": True, "result": boltscan_host(ip, log=print)})
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}, 403


@app.route("/boltscan")
def boltscan_route():
    ip = request.args.get("ip", "")
    if not ip:
        return {"error": "provide ?ip=192.168.x.x"}, 400
    try:
        return jsonify(boltscan_host(ip, log=print))
    except ValueError as exc:
        return {"error": str(exc)}, 403


@app.context_processor
def ui_context():
    return {"prefs": chatstore.prefs(DB_FILE), "themes": chatstore.THEMES}


@app.route("/api/settings", methods=["POST"])
def api_settings():
    chatstore.save_prefs(DB_FILE, req_json())
    return jsonify(chatstore.prefs(DB_FILE))


@app.route("/api/conversations", methods=["GET", "POST"])
def api_conversations():
    if request.method == "POST":
        if not request.is_json:
            abort(415)
        return jsonify({"id": chatstore.ensure(DB_FILE, client_key())})
    return jsonify(chatstore.listing(DB_FILE, client_key()))


@app.route("/api/conversations/<cid>", methods=["GET", "POST", "DELETE"])
def api_conversation(cid):
    if not chatstore.owns(DB_FILE, client_key(), cid):
        abort(404)
    if request.method == "DELETE":
        chatstore.delete(DB_FILE, client_key(), cid)
    elif request.method == "POST":
        content = str(req_json().get("content") or "")[:20000]
        if content:
            chatstore.add(DB_FILE, cid, "assistant", content)
    else:
        return jsonify(chatstore.history(DB_FILE, cid))
    return jsonify({"ok": True})


@app.route("/chat", methods=["POST"])
def chat():
    body = request.get_json(silent=True) or {}
    q = str(body.get("q") or "").strip()
    if not q:
        return {"reply": "Please enter a question or instruction."}, 400

    tok = chatstore.ensure(DB_FILE, client_key(), body.get("conversation_id"))
    push_history(tok, "user", q)


    if re.fullmatch(r"[.!?\s]*(hi|hie|hello|hey|good morning|good afternoon|good evening)[.!?\s]*", q, flags=re.I):
        reply = "Hie! I'm Danet Wizard, your network diagnostics assistant. What would you like to check?"
        push_history(tok, "assistant", reply)
        return {"reply": reply}

    context = _chat_context()
    conversation = get_history(tok)[-8:]
    conversation_text = "\n".join(
        f"{item['role']}: {item['content']}" for item in conversation
    )

    try:
        from danet_modules import analyst as _analyst
        module_context = json.dumps(_analyst.snapshot(3500), ensure_ascii=False, default=str)[:3500]
    except Exception:
        module_context = "{}"
    prompt = f"""
You are DANET WIZ, a network diagnostics and defensive security assistant.
Understand the user's actual intent from the whole message and conversation.
Do not use keyword shortcuts. The mere appearance of words such as "device",
"host", "IP", "MAC", "port", or "network" NEVER means the user wants a list
of every device.

The user may ask about one device by IP, MAC, hostname, vendor, or a reference
such as "that device"; a particular property; the whole network (only when
explicitly requested); diagnosis; comparisons; general networking questions;
a new scan; or a permitted read-only diagnostic tool.

Available scan evidence (compact, latest scan first):
{json.dumps(context, ensure_ascii=False, default=str)[:9000]}

Module telemetry from DANET's other modules (Network Pulse availability, Suricata/Zeek alerts, traffic captures, SNMP, MTR):
{module_context}

Recent conversation:
{conversation_text}

Latest user message:
{q}

Choose one action:
- start_scan: the user clearly asks to run a full network scan.
- prepare_command: the user explicitly asks DANET to execute a Linux/Kali/system command. Put the exact shell command in arguments.command and briefly explain what it will do. Do not execute it now; the server will ask the operator to approve it first. If the requested command is ambiguous or destructive, choose clarify instead.
- run_tool: a specific read-only diagnostic tool is clearly requested and
  necessary. Allowed tools: snort_alerts, bettercap_lan, sniff_scapy,
  tshark_fields, boltscan_host. A passing mention is not a request.
- answer: answer the actual question using relevant evidence. If one host is
  asked about, focus on that host, not the full inventory.
- clarify: ask one essential question if the target or request is ambiguous.
- general: answer a general networking/security question without claiming
  to have inspected the user's network.

Rules:
1. Never invent scan results, device identities, MAC addresses, services,
   vulnerabilities, or tool output.
2. If an IP or MAC is specified, focus on the matching device. If absent from
   the latest scan, say so and explain the next safe step.
3. Use conversational context to resolve "that device". If multiple matches
   are plausible, ask which one.
4. Return exact IP and MAC values from evidence when relevant.
5. List all devices only when the user explicitly asks for a full inventory.
6. An open port or version match alone is not proof of exploitability.
7. Never claim a scan/tool ran unless the server actually runs it.
8. Do not give a canned greeting or canned answer.
9. If evidence is missing, state what is missing.
10. Never prepare commands that delete user data, format disks, overwrite device nodes, disable security controls, or disrupt the host. Ask for clarification when a command's target or effect is unclear.
11. Do not turn ordinary questions into shell commands. Only prepare a command when the user explicitly asks you to execute/run/do it.
12. Use a precise, minimal command and never add sudo unless the user explicitly requests elevated privileges.

Return ONLY valid JSON:
{{
  "action": "start_scan|prepare_command|run_tool|answer|clarify|general",
  "reply": "user-facing response",
  "tool": null,
  "arguments": {{"command": "exact command for prepare_command"}}
}}
For run_tool, select only an allowed tool and provide its arguments.
For other actions set tool to null and arguments to {{}}.
"""
    raw = call_model(prompt, 500)
    if raw is None:
        reply = ("DANET WIZ could not reach the configured language-model API. "
                 "Open Settings in the command centre to check the active AI provider, its API key and model, plus internet connectivity. "
                 "Network scanning and local assessment remain available without the AI API." + ai_failure_reason())
        push_history(tok, "assistant", reply)
        return {"reply": reply}, 503
    try:
        cleaned = raw.strip()
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.I)
        plan = json.loads(cleaned)
    except (json.JSONDecodeError, TypeError):
        retry = (
            "Convert the following into the required JSON object only. "
            "Do not add facts or change the intended answer.\n" + raw
        )
        try:
            retry_raw = call_model(retry, 900)
            retry_clean = re.sub(r"^```(?:json)?\s*|\s*```$", "", (retry_raw or "").strip(), flags=re.I)
            plan = json.loads(retry_clean)
        except (json.JSONDecodeError, TypeError):
            reply = "I couldn't reliably interpret that request. Please rephrase it or try again."
            push_history(tok, "assistant", reply)
            return {"reply": reply}

    if not isinstance(plan, dict):
        reply = "I couldn't reliably interpret that request. Please rephrase it."
        push_history(tok, "assistant", reply)
        return {"reply": reply}
    action = plan.get("action")
    reply = str(plan.get("reply") or "").strip()

    if action == "start_scan":
        if not reply:
            reply = "I'll start the authorized local-network scan."
        push_history(tok, "assistant", reply)
        return {"reply": reply, "action": "scan"}

    if action == "prepare_command":
        if os.environ.get("DANET_ENABLE_COMMAND_EXECUTION", "0").strip() != "1":
            reply = "Command execution is currently disabled. To enable it, set DANET_ENABLE_COMMAND_EXECUTION=1 in the local .env file and restart DANET. I can still explain or prepare commands without executing them."
            push_history(tok, "assistant", reply)
            return {"reply": reply}
        allowed_clients = {x.strip() for x in os.environ.get("DANET_COMMAND_CLIENTS", "127.0.0.1,::1").split(",") if x.strip()}
        if client_key() not in allowed_clients:
            reply = "This browser is not authorized to execute host commands. Add its trusted LAN IP to DANET_COMMAND_CLIENTS in .env, then restart DANET."
            push_history(tok, "assistant", reply)
            return {"reply": reply}
        command = str((plan.get("arguments") or {}).get("command") or "").strip()
        if not command or len(command) > 2000 or "\x00" in command:
            reply = "I couldn't prepare a valid command. Please specify the operation more clearly."
            push_history(tok, "assistant", reply)
            return {"reply": reply}
        token = secrets.token_urlsafe(24)
        with PENDING_LOCK:
            expired = [key for key, value in PENDING_COMMANDS.items() if value.get("expires", 0) < time.time()]
            for key in expired:
                PENDING_COMMANDS.pop(key, None)
            PENDING_COMMANDS[token] = {"command": command, "client": client_key(), "expires": time.time() + 120}
        reply = (reply or "I can run that command.") + "\n\nCOMMAND PREVIEW (not executed):\n" + command + "\nApprove execution?"
        push_history(tok, "assistant", reply)
        return {"reply": reply, "action": "prepare_command", "command": command, "approval_token": token}

    if action == "run_tool":
        try:
            result = _run_requested_tool(plan)
            tool_prompt = (
                "Answer the user's original request using only this diagnostic "
                "tool result. Explain limitations and do not invent facts.\n"
                f"User request: {q}\nTool: {plan.get('tool')}\n"
                f"Result: {json.dumps(result, ensure_ascii=False, default=str)[:16000]}"
            )
            reply = call_model(tool_prompt, 500) or "The diagnostic ran, but DANET WIZ AI service could not summarize the result." + ai_failure_reason()
        except Exception as exc:
            app.logger.exception("Requested diagnostic tool failed")
            reply = f"I couldn't complete that diagnostic operation: {type(exc).__name__}: {exc}"

    if action not in {"answer", "clarify", "general", "run_tool"}:
        reply = "I couldn't determine the intended operation. Please rephrase the request."

    if not reply:
        reply = "I don't have enough information to answer that accurately. What specific device, address, or result are you referring to?"

    push_history(tok, "assistant", reply)
    return {"reply": reply}


@app.route("/login", methods=["GET", "POST"])
def login():

    return redirect("/dashboard")


@app.route("/logout", methods=["POST", "GET"])
def logout():
    return redirect("/dashboard")


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html", model=ai_providers.active_model(), version=APP_VERSION)

@app.route("/api/integrations")
def api_integrations():
    import shutil
    active = ai_providers.active_provider()
    key = bool(ai_providers.api_key(active))
    return jsonify({
        "ok": True,
        "ai": {"provider": active, "label": ai_providers.PROVIDERS[active]["label"], "configured": key,
               "model": ai_providers.model_name(active), "status": "configured" if key else "missing_api_key"},
        "groq": {"configured": bool(ai_providers.api_key("groq")), "model": ai_providers.model_name("groq"),
                 "status": "configured" if ai_providers.api_key("groq") else "missing_api_key"},
        "scanner": {"nmap": shutil.which("nmap") is not None,
                    "arp_scan": shutil.which("arp-scan") is not None,
                    "boltscan": shutil.which("boltscan") is not None},
        "database": {"ready": DB_FILE.exists()},
    })


@app.route("/api/exploit/validate", methods=["POST"])
def api_exploit_validate():
    body = request.get_json(silent=True) or {}
    target = str(body.get("target") or "").strip()
    if not target:
        return {"ok": False, "error": "Provide a target IPv4 address."}, 400
    try:
        iface, primary = local_network()
        if primary is None:
            return {"ok": False, "error": "DANET WIZ cannot determine the active private lab subnet."}, 409
        from exploit_lab import validate_target
        result = validate_target(target, primary, body.get("checks"))
        ident = create_investigation(
            DB_FILE, f"Controlled validation: {target}", target,
            "Non-destructive exploitability pre-check", {"validation": result}
        )
        result["investigation_id"] = ident
        return jsonify({"ok": True, "result": result})
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}, 403
    except Exception as exc:
        app.logger.exception("Controlled validation failed")
        return {"ok": False, "error": f"Validation failed: {type(exc).__name__}"}, 500


@app.route("/api/tls-audit", methods=["POST"])
def api_tls_audit():
    body = request.get_json(silent=True) or {}
    target = str(body.get("target") or "").strip()
    if not target:
        return {"ok": False, "error": "Provide a target IPv4 address."}, 400
    try:
        https_port = int(body.get("https_port") or 443)
        http_port = int(body.get("http_port") or 80)
        if not (1 <= https_port <= 65535 and 1 <= http_port <= 65535):
            raise ValueError
    except (TypeError, ValueError):
        return {"ok": False, "error": "Ports must be whole numbers between 1 and 65535."}, 400
    try:
        iface, primary = local_network()
        if primary is None:
            return {"ok": False, "error": "DANET WIZ cannot determine the active private lab subnet."}, 409
        from tls_audit import audit_target
        result = audit_target(target, primary, https_port, http_port)
        ident = create_investigation(
            DB_FILE, f"TLS/HTTP security audit: {target}", target,
            "Read-only TLS certificate, protocol and header review", {"tls_audit": result}
        )
        result["investigation_id"] = ident
        return jsonify({"ok": True, "result": result})
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}, 403
    except Exception as exc:
        app.logger.exception("TLS audit failed")
        return {"ok": False, "error": f"Audit failed: {type(exc).__name__}"}, 500


@app.route("/api/dashboard")
def api_dashboard():
    with LOCK:
        history = list(SCAN_HISTORY)
    return jsonify(dashboard_snapshot(DB_FILE, history))

@app.route("/api/security")
def api_security():
    try:
        with sqlite3.connect(DB_FILE, timeout=15) as db:
            row = db.execute("SELECT security_json FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        if row:
            return jsonify(json.loads(row[0] or "{}"))
    except (sqlite3.Error, json.JSONDecodeError):
        app.logger.exception("Could not load latest security assessment")
    return jsonify({"finding_count":0,"severity_counts":{},"findings":[],"limitations":["Run a scan to generate evidence."]})

@app.route("/api/device/<path:device_key>")
def api_device(device_key):
    from intelligence import connect
    with connect(DB_FILE) as db:
        row = db.execute("SELECT * FROM device_profiles WHERE device_key=?", (device_key.lower(),)).fetchone()
        if not row: return {"error":"Device profile not found. Run a scan first."}, 404
        profile = dict(row); profile["device"] = json.loads(profile.pop("device_json") or "{}")
        observations = [dict(r) for r in db.execute("SELECT observed_at,ip,mac,device_json FROM device_observations WHERE device_key=? ORDER BY id DESC LIMIT 50", (device_key.lower(),))]
        events = [dict(r) for r in db.execute("SELECT * FROM network_events WHERE device_key=? ORDER BY id DESC LIMIT 50", (device_key.lower(),))]
    for item in observations: item["device"] = json.loads(item.pop("device_json") or "{}")
    for item in events: item["evidence"] = json.loads(item.pop("evidence_json") or "{}")
    return jsonify({"profile":profile,"observations":observations,"events":events})

@app.route("/api/events/<int:event_id>", methods=["POST"])
def api_event_update(event_id):
    from intelligence import connect
    status = str(req_json().get("status", "")).lower()
    if status not in {"open", "acknowledged", "resolved", "false_positive"}: return {"error":"Invalid event status."}, 400
    with connect(DB_FILE) as db:
        cur = db.execute("UPDATE network_events SET status=? WHERE id=?", (status,event_id))
        if not cur.rowcount: return {"error":"Event not found."}, 404
    return {"ok":True,"status":status}

@app.route("/api/investigations", methods=["POST"])
def api_create_investigation():
    body=req_json(); title=str(body.get("title") or "Network investigation").strip(); target=str(body.get("target") or "").strip(); summary=str(body.get("summary") or "Investigation opened.").strip()
    if not title: return {"error":"A title is required."},400
    ident=create_investigation(DB_FILE,title,target,summary,body.get("evidence") or {})
    return {"ok":True,"id":ident}

@app.route("/api/investigations/<int:ident>", methods=["POST"])
def api_update_investigation(ident):
    body=req_json(); status=body.get("status")
    if status is not None and status not in {"open","in_progress","resolved","closed"}: return {"error":"Invalid status."},400
    ok=update_investigation(DB_FILE,ident,status,body.get("action"),body.get("evidence"))
    return ({"ok":True} if ok else ({"error":"Investigation not found."},404))

@app.route("/api/investigations/<int:ident>/verify", methods=["POST"])
def api_verify_investigation(ident):
    from intelligence import connect
    with connect(DB_FILE) as db:
        row=db.execute("SELECT * FROM investigations WHERE id=?",(ident,)).fetchone()
    if not row: return {"error":"Investigation not found."},404
    evidence=json.loads(row["evidence_json"] or "{}")
    finding=evidence.get("finding") or {}
    if not finding: return {"error":"This case has no linked security finding to verify."},400
    try:
        with sqlite3.connect(DB_FILE, timeout=15) as db:
            latest_row=db.execute("SELECT created_at,data_json,diagnosis_json,security_json FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        latest=({"created_at":latest_row[0],"data":json.loads(latest_row[1] or "{}"),
                 "result":json.loads(latest_row[2] or "{}"),"security":json.loads(latest_row[3] or "{}")} if latest_row else {})
    except (sqlite3.Error,json.JSONDecodeError):
        latest={}
    if not latest: return {"error":"Run a fresh network scan before verification."},409
    remaining=any(x.get("ip")==finding.get("ip") and x.get("title")==finding.get("title") for x in (latest.get("security") or {}).get("findings",[]))
    result={"verified_at":datetime.now().astimezone().isoformat(),"result":"still_present" if remaining else "not_observed_in_latest_scan","finding_title":finding.get("title"),"target":finding.get("ip"),"scan_time":latest.get("created_at")}
    update_investigation(DB_FILE,ident,"in_progress" if remaining else "resolved",("Verification: finding remains present." if remaining else "Verification: finding was not observed in the latest scan."),{"verification":result})
    return {"ok":True,"verification":result}

@app.route("/api/pcap", methods=["POST"])
def api_pcap():
    import shutil, subprocess
    from werkzeug.utils import secure_filename
    upload=request.files.get("file")
    if not upload: return {"error":"Select a PCAP or PCAPNG file."},400
    name=secure_filename(upload.filename or "capture.pcap")
    if not name.lower().endswith((".pcap",".pcapng")): return {"error":"Only .pcap and .pcapng files are accepted."},400
    tshark=shutil.which("tshark")
    if not tshark: return {"error":"tshark is not installed. Install Wireshark/tshark to enable PCAP analysis."},503
    target=DATA_DIR / ("capture_" + uuid.uuid4().hex + (".pcapng" if name.lower().endswith(".pcapng") else ".pcap"))
    try:
        upload.save(target)
        if target.stat().st_size > 25*1024*1024: return {"error":"Capture exceeds the 25 MB analysis limit."},413
        cmd=[tshark,"-r",str(target),"-q","-z","io,phs"]
        run=subprocess.run(cmd,capture_output=True,text=True,timeout=45,check=False)
        conv=subprocess.run([tshark,"-r",str(target),"-q","-z","conv,ip"],capture_output=True,text=True,timeout=45,check=False)
        if run.returncode not in (0,): return {"error":"tshark could not parse this capture.","detail":run.stderr[-1200:]},422
        endpoints=subprocess.run([tshark,"-r",str(target),"-T","fields","-e","ip.src","-e","ip.dst"],capture_output=True,text=True,timeout=45,check=False)
        observed_ips=set()
        for line in endpoints.stdout.splitlines():
            observed_ips.update(x.strip() for x in line.split("\t") if x.strip())
        from intelligence import connect
        with connect(DB_FILE) as db:
            indicators=[dict(x) for x in db.execute("SELECT * FROM threat_indicators").fetchall()]
        matches=[x for x in indicators if x.get("indicator_type") in {"ip","ipv4","ipv6"} and x.get("indicator") in observed_ips]
        summary={"filename":name,"size_bytes":target.stat().st_size,"protocol_hierarchy":run.stdout[:12000],"ip_conversations":conv.stdout[:16000],"observed_ip_count":len(observed_ips),"threat_intelligence_matches":matches,"analysis":"Offline metadata inspection only. Payload contents are not automatically extracted. IOC matches are exact IP matches against the configured local feed."}
        ident=create_investigation(DB_FILE,"PCAP analysis: "+name,name,"Offline packet-capture metadata review",summary)
        return {"ok":True,"investigation_id":ident,"analysis":summary}
    except subprocess.TimeoutExpired: return {"error":"PCAP analysis exceeded the time limit."},408
    finally:
        try: target.unlink(missing_ok=True)
        except OSError: pass

@app.route("/api/report.pdf")
def api_report_pdf():
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        import io
        from xml.sax.saxutils import escape
    except ImportError: return {"error":"Install reportlab to generate PDF reports."},503
    try:
        with sqlite3.connect(DB_FILE, timeout=15) as db:
            row=db.execute("SELECT created_at,data_json,diagnosis_json,security_json FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        latest=({"created_at":row[0],"data":json.loads(row[1] or "{}"),
                 "result":json.loads(row[2] or "{}"),"security":json.loads(row[3] or "{}")} if row else {})
    except (sqlite3.Error,json.JSONDecodeError):
        latest={}
    if not latest: return {"error":"Run a scan before generating a report."},409
    data=latest.get("data") or {}; sec=latest.get("security") or {}; styles=getSampleStyleSheet(); buf=io.BytesIO()
    doc=SimpleDocTemplate(buf,pagesize=A4,rightMargin=16*mm,leftMargin=16*mm,topMargin=16*mm,bottomMargin=16*mm)
    story=[Paragraph("DANET WIZ | NETWORK SECURITY ASSESSMENT",styles["Title"]),Paragraph("Evidence-based local network review",styles["Normal"]),Spacer(1,8*mm)]
    lan=data.get("lan") or {}; counts=sec.get("severity_counts") or {}
    rows=[["Metric","Observed value"],["Subnet",str(lan.get("subnet") or "Unknown")],["Devices",str(len(lan.get("devices") or []))],["Findings",str(sec.get("finding_count",0))],["Risk score",str(risk_score(sec))+" / 100"],["Critical / High / Medium",f"{counts.get('critical',0)} / {counts.get('high',0)} / {counts.get('medium',0)}"]]
    table=Table(rows,colWidths=[55*mm,115*mm]); table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor('#18242b')),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.HexColor('#cbd5e1')),("PADDING",(0,0),(-1,-1),7)])); story += [table,Spacer(1,7*mm),Paragraph("Device inventory",styles["Heading2"])]
    for d in (lan.get("devices") or [])[:100]: story.append(Paragraph(escape(f"{d.get('ip','?')} | {d.get('hostname') or 'Unknown host'} | {d.get('vendor') or 'Unknown vendor'} | MAC {d.get('mac') or 'unknown'}"),styles["BodyText"]))
    story += [Spacer(1,5*mm),Paragraph("Security findings",styles["Heading2"])]
    for f in (sec.get("findings") or [])[:150]:
        story.append(Paragraph(f"<b>[{escape(str(f.get('severity','info')).upper())}] {escape(str(f.get('title','Finding')))}</b> — {escape(str(f.get('ip') or 'No target IP'))}",styles["BodyText"]))
        story.append(Paragraph("Evidence: "+escape(str(f.get("evidence") or "Not supplied")),styles["BodyText"]))
        story.append(Paragraph("Recommended action: "+escape(str(f.get("remediation") or "Review vendor guidance.")),styles["BodyText"]))
        story.append(Spacer(1,3*mm))
    story += [Spacer(1,4*mm),Paragraph("Limitations",styles["Heading2"])]
    for item in sec.get("limitations",[]): story.append(Paragraph(escape(str(item)),styles["BodyText"]))
    doc.build(story); buf.seek(0)
    return Response(buf.getvalue(),mimetype="application/pdf",headers={"Content-Disposition":"attachment; filename=danet-wiz-network-report.pdf"})

@app.route("/api/threat-feed/refresh", methods=["POST"])
def api_threat_refresh():
    import urllib.request
    url=os.environ.get("BANET_THREAT_FEED_URL","").strip()
    if not url.startswith("https://"): return {"error":"Set BANET_THREAT_FEED_URL to a trusted HTTPS JSON feed first."},400
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"BANET-Defensive-Monitor/1.0"})
        with urllib.request.urlopen(req,timeout=8) as response: raw=response.read(2*1024*1024+1)
        if len(raw)>2*1024*1024: return {"error":"Feed exceeds 2 MB."},413
        items=json.loads(raw.decode("utf-8")); items=items if isinstance(items,list) else items.get("indicators",[])
        imported=0
        from intelligence import connect
        with connect(DB_FILE) as db:
            for item in items[:5000]:
                indicator=str(item.get("indicator") or item.get("value") or "").strip()
                typ=str(item.get("type") or "unknown").lower(); sev=str(item.get("severity") or "info").lower()
                if not indicator or len(indicator)>255 or sev not in {"critical","high","medium","low","info"}: continue
                db.execute("INSERT OR REPLACE INTO threat_indicators VALUES(?,?,?,?,?,CURRENT_TIMESTAMP)",(indicator,typ,str(item.get("source") or "configured-feed")[:120],sev,str(item.get("description") or "")[:1000]))
                imported+=1
        return {"ok":True,"imported":imported}
    except Exception as exc:
        app.logger.exception("Threat feed refresh failed")
        return {"error":f"Feed import failed: {type(exc).__name__}"},502


init_db()
init_intelligence_db(DB_FILE)
from danet_modules import api as module_api
module_api.register(app, DB_FILE, DATA_DIR)

if __name__ == "__main__":


    app.run(host=os.environ.get("DANET_HOST", "0.0.0.0"), port=int(os.environ.get("DANET_WIZ_PORT", os.environ.get("BANET_PORT", "5000"))), debug=False, threaded=True)
