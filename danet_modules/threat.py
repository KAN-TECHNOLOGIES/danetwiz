from __future__ import annotations
import json, os, shutil, tempfile
from pathlib import Path
import danet_modules as core
from danet_modules import connect, now, run_tool, add_event, device_for_ip, state_get, state_set

SURICATA_SEV = {1: "high", 2: "medium", 3: "low"}
ZEEK_DIRS = ["/opt/zeek/logs/current", "/usr/local/zeek/logs/current", "/var/log/zeek/current",
             "/var/log/zeek", "/opt/zeek/spool/zeek", "/usr/local/zeek/spool/zeek"]
MAX_INGEST_LINES = 5000


def suricata_eve_path():
    return os.environ.get("DANET_SURICATA_EVE", "/var/log/suricata/eve.json")


def zeek_log_dir():
    env = os.environ.get("DANET_ZEEK_LOGS", "").strip()
    for cand in ([env] if env else []) + ZEEK_DIRS:
        if cand and os.path.isdir(cand) and (os.path.exists(os.path.join(cand, "conn.log")) or os.path.exists(os.path.join(cand, "notice.log"))):
            return cand
    return None


def parse_eve_alert(line):
    try:
        evt = json.loads(line)
    except ValueError:
        return None
    if evt.get("event_type") != "alert" or not isinstance(evt.get("alert"), dict):
        return None
    a = evt["alert"]
    sev = SURICATA_SEV.get(int(a.get("severity") or 3), "info")
    return {"ts": evt.get("timestamp") or now(), "source": "suricata", "signature": a.get("signature"),
            "category": a.get("category"), "severity": sev, "src_ip": evt.get("src_ip"),
            "dst_ip": evt.get("dest_ip"), "proto": evt.get("proto"),
            "raw": {"sid": a.get("signature_id"), "action": a.get("action"), "dest_port": evt.get("dest_port"),
                    "src_port": evt.get("src_port"), "app_proto": evt.get("app_proto")}}


def _store_alert(alert):
    dev = device_for_ip(alert.get("src_ip")) or device_for_ip(alert.get("dst_ip"))
    key = dev["device_key"] if dev else None
    with connect() as db:
        db.execute("INSERT INTO threat_alerts(ts,source,signature,category,severity,src_ip,dst_ip,proto,device_key,raw_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (alert["ts"], alert["source"], alert.get("signature"), alert.get("category"), alert["severity"],
                    alert.get("src_ip"), alert.get("dst_ip"), alert.get("proto"), key, json.dumps(alert.get("raw") or {})))
    if alert["severity"] in ("high", "medium", "critical"):
        who = f" · device {dev.get('hostname') or dev.get('vendor') or dev['device_key']}" if dev else ""
        add_event(alert["severity"], f"{alert['source']}_alert", f"{alert['source'].title()}: {alert.get('signature') or 'alert'}",
                  f"{alert.get('src_ip')} → {alert.get('dst_ip')} ({alert.get('category') or 'uncategorised'}){who}",
                  device_key=key, ip=alert.get("src_ip"), evidence=alert.get("raw"))
    return key


def ingest_suricata(path=None):
    path = path or suricata_eve_path()
    if not os.path.exists(path):
        return {"ok": False, "error": f"Suricata log not found: {path}. Install/start Suricata or set DANET_SURICATA_EVE."}
    try:
        size = os.path.getsize(path); ino = os.stat(path).st_ino
        marker = f"suricata_offset:{path}"
        saved = (state_get(marker) or "0:0").split(":")
        offset = int(saved[0]) if len(saved) == 2 and int(saved[1]) == ino else 0
        if offset > size:
            offset = 0

        partial = False
        if state_get(marker) is None and size > 2_000_000:
            offset, partial = size - 2_000_000, True
        new = 0
        with open(path, "rb") as f:
            f.seek(offset)
            if partial:
                f.readline()
            for i, raw in enumerate(f):
                if i >= MAX_INGEST_LINES:
                    break
                alert = parse_eve_alert(raw.decode("utf-8", "replace"))
                if alert:
                    _store_alert(alert); new += 1
            end = f.tell()
        state_set(marker, f"{end}:{ino}")
        return {"ok": True, "new_alerts": new}
    except PermissionError:
        return {"ok": False, "error": f"No permission to read {path}. Add the DANET user to the 'adm' group or adjust log permissions."}
    except OSError as exc:
        return {"ok": False, "error": str(exc)}


def parse_zeek_log(text):
    rows, fields, sep = [], None, "\t"
    for line in text.splitlines():
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#separator"):
                spec = line.split(" ", 1)[1].strip()
                sep = bytes(spec, "utf-8").decode("unicode_escape") if spec.startswith("\\x") else spec
            elif line.startswith("#fields"):
                fields = line.split(sep)[1:]
            continue
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
        elif fields:
            vals = line.split(sep)
            rows.append(dict(zip(fields, vals)))
    return rows


def read_zeek(name, directory=None, limit=2000):
    directory = directory or zeek_log_dir()
    if not directory:
        return []
    path = os.path.join(directory, name)
    if not os.path.exists(path):
        return []
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            header = ""
            if size > 1_500_000:

                head_lines = []
                for raw in f:
                    if not raw.startswith(b"#"):
                        break
                    head_lines.append(raw.decode("utf-8", "replace"))
                header = "".join(head_lines)
                f.seek(size - 1_500_000); f.readline()
            else:
                f.seek(0)
            text = header + f.read().decode("utf-8", "replace")
        return parse_zeek_log(text)[-limit:]
    except OSError:
        return []


def ingest_zeek(directory=None):
    directory = directory or zeek_log_dir()
    if not directory:
        return {"ok": False, "error": "Zeek logs not found. Set DANET_ZEEK_LOGS to the active log directory."}
    last = float(state_get("zeek_last_ts", "0") or 0)
    new, top = 0, last
    for name, sev in (("notice.log", "medium"), ("weird.log", "low")):
        for r in read_zeek(name, directory):
            try:
                ts = float(r.get("ts") or 0)
            except ValueError:
                continue
            if ts <= last:
                continue
            top = max(top, ts)
            sig = r.get("note") or r.get("name") or name
            src = r.get("src") or r.get("id.orig_h"); dst = r.get("dst") or r.get("id.resp_h")
            _store_alert({"ts": now(), "source": "zeek", "signature": sig, "category": name.replace(".log", ""),
                          "severity": sev, "src_ip": None if src in (None, "-", "(empty)") else src,
                          "dst_ip": None if dst in (None, "-", "(empty)") else dst, "proto": r.get("proto"),
                          "raw": {"msg": r.get("msg") or r.get("addl"), "zeek_ts": ts}})
            new += 1
    state_set("zeek_last_ts", top)
    return {"ok": True, "new_alerts": new, "directory": directory}


def zeek_protocol_summary(directory=None):
    directory = directory or zeek_log_dir()
    if not directory:
        return {"available": False}
    import collections
    svc = collections.Counter(r.get("service") for r in read_zeek("conn.log", directory) if r.get("service") not in (None, "-", "(empty)"))
    dns = collections.Counter(r.get("query") for r in read_zeek("dns.log", directory) if r.get("query") not in (None, "-"))
    ssl = collections.Counter(r.get("server_name") for r in read_zeek("ssl.log", directory) if r.get("server_name") not in (None, "-"))
    http = collections.Counter(r.get("host") for r in read_zeek("http.log", directory) if r.get("host") not in (None, "-"))
    return {"available": True, "directory": directory,
            "services": svc.most_common(8), "dns_queries": dns.most_common(10),
            "tls_server_names": ssl.most_common(10), "http_hosts": http.most_common(10)}


def suricata_on_pcap(pcap_path, timeout=180):
    if not shutil.which("suricata"):
        return {"ok": False, "error": "suricata is not installed."}
    cfg = os.environ.get("DANET_SURICATA_CONFIG", "/etc/suricata/suricata.yaml")
    if not os.path.exists(cfg):
        return {"ok": False, "error": f"Suricata config not found at {cfg} (set DANET_SURICATA_CONFIG)."}
    out_dir = tempfile.mkdtemp(prefix="danet-suri-", dir=str(core.DATA_DIR))
    rc, out, err = run_tool(["suricata", "-c", cfg, "-r", str(pcap_path), "-l", out_dir, "-k", "none"], timeout)
    eve = os.path.join(out_dir, "eve.json")
    alerts = []
    if os.path.exists(eve):
        with open(eve, encoding="utf-8", errors="replace") as f:
            for line in f:
                a = parse_eve_alert(line)
                if a:
                    alerts.append(a)
    shutil.rmtree(out_dir, ignore_errors=True)
    if rc != 0 and not alerts:
        return {"ok": False, "error": (err or out)[-400:] or "suricata failed"}
    for a in alerts[:500]:
        a["source"] = "suricata-offline"
        _store_alert(a)
    return {"ok": True, "alerts": [{"signature": a["signature"], "severity": a["severity"], "src": a["src_ip"], "dst": a["dst_ip"]} for a in alerts[:50]],
            "total": len(alerts)}


def zeek_on_pcap(pcap_path, label, timeout=180):
    if not shutil.which("zeek"):
        return {"ok": False, "error": "zeek is not installed."}
    out_dir = Path(core.DATA_DIR) / "forensics" / label
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    import subprocess
    try:
        p = subprocess.run(["zeek", "-C", "-r", str(pcap_path)], cwd=out_dir, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": str(exc)}
    logs = sorted(x.name for x in out_dir.glob("*.log"))
    if not logs:
        return {"ok": False, "error": (p.stderr or "Zeek produced no logs")[-300:]}
    return {"ok": True, "directory": str(out_dir), "logs": logs, "summary": zeek_protocol_summary(str(out_dir))}


def recent_alerts(limit=100, source=None):
    q = "SELECT * FROM threat_alerts" + (" WHERE source LIKE ?" if source else "") + " ORDER BY id DESC LIMIT ?"
    args = ((source + "%", limit) if source else (limit,))
    with connect() as db:
        rows = [dict(r) for r in db.execute(q, args)]
    for r in rows:
        r["raw"] = json.loads(r.pop("raw_json") or "{}")
    return rows


def status():
    rc, out, _ = run_tool(["systemctl", "is-active", "suricata"], 4)
    eve = suricata_eve_path()
    return {"suricata": {"installed": bool(shutil.which("suricata")), "service": out.strip() or "unknown",
                          "eve_path": eve, "eve_readable": os.access(eve, os.R_OK)},
            "zeek": {"installed": bool(shutil.which("zeek")), "log_dir": zeek_log_dir()}}
