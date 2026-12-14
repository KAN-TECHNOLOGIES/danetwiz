from __future__ import annotations
import json, os, shutil, sqlite3, subprocess, getpass
from datetime import datetime, timezone
from pathlib import Path

DB_PATH: Path | None = None
DATA_DIR: Path | None = None

TOOLS = {
    "nmap": "Network Discovery", "arp-scan": "Network Discovery",
    "tshark": "Traffic Intelligence", "tcpdump": "Traffic Intelligence (optional)",
    "ntopng": "Traffic Intelligence (flow analytics)", "suricata": "Threat Detection",
    "zeek": "Threat Detection / Forensics", "ping": "Network Pulse",
    "snmpget": "Infrastructure Intelligence", "snmpbulkwalk": "Infrastructure Intelligence",
    "mtr": "Network Diagnostics",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS module_state (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS traffic_captures (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, engine TEXT, iface TEXT,
  seconds INTEGER, packets INTEGER, bytes INTEGER, pcap_path TEXT, sha256 TEXT,
  investigation_id INTEGER, summary_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS traffic_flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT, capture_id INTEGER NOT NULL, ts TEXT NOT NULL,
  src TEXT, dst TEXT, proto TEXT, packets INTEGER, bytes INTEGER);
CREATE INDEX IF NOT EXISTS idx_flows_src ON traffic_flows(src);
CREATE INDEX IF NOT EXISTS idx_flows_dst ON traffic_flows(dst);
CREATE TABLE IF NOT EXISTS threat_alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, source TEXT NOT NULL,
  signature TEXT, category TEXT, severity TEXT NOT NULL, src_ip TEXT, dst_ip TEXT,
  proto TEXT, device_key TEXT, raw_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS idx_threat_ts ON threat_alerts(ts);
CREATE TABLE IF NOT EXISTS pulse_targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, host TEXT NOT NULL,
  method TEXT NOT NULL DEFAULT 'icmp', port INTEGER, interval_s INTEGER NOT NULL DEFAULT 30,
  enabled INTEGER NOT NULL DEFAULT 1, device_key TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pulse_checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER NOT NULL, ts TEXT NOT NULL,
  up INTEGER NOT NULL, latency_ms REAL);
CREATE INDEX IF NOT EXISTS idx_pulse_checks ON pulse_checks(target_id, ts);
CREATE TABLE IF NOT EXISTS pulse_state (
  target_id INTEGER PRIMARY KEY, status TEXT NOT NULL, fail_streak INTEGER NOT NULL DEFAULT 0,
  since TEXT, last_unstable_event TEXT);
CREATE TABLE IF NOT EXISTS snmp_targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 161, version TEXT NOT NULL DEFAULT '2c',
  community TEXT, v3_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL,
  last_poll_at TEXT, last_poll_json TEXT);
CREATE TABLE IF NOT EXISTS snmp_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER NOT NULL, ts REAL NOT NULL,
  ifindex INTEGER NOT NULL, in_octets INTEGER, out_octets INTEGER, hc INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_snmp_samples ON snmp_samples(target_id, ts);
CREATE TABLE IF NOT EXISTS diag_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, tool TEXT NOT NULL,
  target TEXT, result_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, investigation_id INTEGER,
  kind TEXT NOT NULL, title TEXT NOT NULL, ref_path TEXT, sha256 TEXT, size INTEGER,
  meta_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS idx_evidence_inv ON evidence(investigation_id);
"""


def now():
    return datetime.now(timezone.utc).isoformat()


def init(db_path, data_dir):
    global DB_PATH, DATA_DIR
    DB_PATH, DATA_DIR = Path(db_path), Path(data_dir)
    DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    (DATA_DIR / "captures").mkdir(mode=0o700, exist_ok=True)
    with connect() as db:
        db.executescript(SCHEMA)


class _Conn(sqlite3.Connection):
    def __exit__(self, exc_type, exc, tb):
        try:
            return super().__exit__(exc_type, exc, tb)
        finally:
            self.close()


def connect():
    db = sqlite3.connect(DB_PATH, timeout=15, factory=_Conn)
    db.row_factory = sqlite3.Row
    return db


def state_get(key, default=None):
    with connect() as db:
        row = db.execute("SELECT value FROM module_state WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def state_set(key, value):
    with connect() as db:
        db.execute("INSERT OR REPLACE INTO module_state(key,value) VALUES(?,?)", (key, str(value)))


def tool_status():
    out = {}
    for name, module in TOOLS.items():
        path = shutil.which(name)
        out[name] = {"installed": bool(path), "path": path, "module": module}
    return out


def run_tool(args, timeout=30, input_text=None):
    try:
        p = subprocess.run([str(a) for a in args], shell=False, capture_output=True, text=True,
                           timeout=timeout, input=input_text, check=False,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timed out"
    except OSError as exc:
        return -1, "", str(exc)


def sudo_prefix():
    return [] if (hasattr(os, "geteuid") and os.geteuid() == 0) else ["sudo", "-n"]


def current_user():
    try:
        return getpass.getuser()
    except Exception:
        return "root"


def device_for_ip(ip):
    if not ip:
        return None
    with connect() as db:
        row = db.execute("SELECT device_key,hostname,vendor,mac FROM device_profiles WHERE ip=? "
                         "ORDER BY last_seen DESC LIMIT 1", (ip,)).fetchone()
    return dict(row) if row else None


def add_event(severity, event_type, title, description, device_key=None, ip=None, evidence=None):
    with connect() as db:
        db.execute("INSERT INTO network_events(created_at,severity,event_type,title,description,device_key,ip,evidence_json) "
                   "VALUES(?,?,?,?,?,?,?,?)",
                   (now(), severity, event_type, title[:200], description[:1500], device_key, ip,
                    json.dumps(evidence or {}, default=str)))
