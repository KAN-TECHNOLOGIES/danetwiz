from __future__ import annotations
import os
import ipaddress, re, shutil, socket, threading, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
import danet_modules as core
from danet_modules import connect, now, run_tool, add_event, state_get, state_set

DOWN_AFTER = 3
FLAP_WINDOW = 10
FLAP_THRESHOLD = 4
UNSTABLE_COOLDOWN_S = 1800
MIN_INTERVAL, MAX_INTERVAL = 10, 3600

_thread = None
_stop = threading.Event()
_lock = threading.Lock()


def valid_host(host):
    try:
        a = ipaddress.ip_address(str(host).strip())
    except ValueError:
        raise ValueError("Enter an IP address (e.g. 192.168.1.1).")
    if not (a.is_private or a.is_loopback or a.is_link_local):
        raise ValueError("Network Pulse only monitors private, loopback or link-local addresses.")
    return str(a)


def add_target(name, host, method="icmp", port=None, interval_s=30, device_key=None):
    host = valid_host(host)
    method = (method or "icmp").lower()
    if method not in ("icmp", "tcp"):
        raise ValueError("Method must be icmp or tcp.")
    if method == "tcp":
        port = int(port or 0)
        if not 1 <= port <= 65535:
            raise ValueError("TCP checks need a port between 1 and 65535.")
    else:
        port = None
    interval_s = max(MIN_INTERVAL, min(int(interval_s or 30), MAX_INTERVAL))
    name = (name or host).strip()[:80] or host
    with connect() as db:
        cur = db.execute("INSERT INTO pulse_targets(name,host,method,port,interval_s,enabled,device_key,created_at) VALUES(?,?,?,?,?,1,?,?)",
                         (name, host, method, port, interval_s, device_key, now()))
        tid = cur.lastrowid
        db.execute("INSERT OR REPLACE INTO pulse_state(target_id,status,fail_streak,since) VALUES(?,?,0,?)", (tid, "unknown", now()))
    return tid


def delete_target(tid):
    with connect() as db:
        for t in ("pulse_checks", "pulse_state"):
            db.execute(f"DELETE FROM {t} WHERE target_id=?", (tid,))
        db.execute("DELETE FROM pulse_targets WHERE id=?", (tid,))


def set_enabled(tid, enabled):
    with connect() as db:
        db.execute("UPDATE pulse_targets SET enabled=? WHERE id=?", (1 if enabled else 0, tid))


def check_icmp(host, timeout=2):
    if not shutil.which("ping"):
        return False, None
    if os.name == "nt":
        rc, out, _ = run_tool(["ping", "-n", "1", "-w", str(int(timeout * 1000)), host], timeout + 3)
    else:
        rc, out, _ = run_tool(["ping", "-n", "-c", "1", "-W", str(timeout), host], timeout + 3)
    m = re.search(r"time[=<]([\d.]+)\s*ms", out)
    return (rc == 0), (float(m.group(1)) if m else None)


def check_tcp(host, port, timeout=2.0):
    start = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True, round((time.monotonic() - start) * 1000, 2)
    except OSError:
        return False, None


def run_check(target):
    if target["method"] == "tcp":
        return check_tcp(target["host"], target["port"])
    return check_icmp(target["host"])


def _transitions(ups):
    return sum(1 for a, b in zip(ups, ups[1:]) if a != b)


def record_result(target, up, latency, ts=None):
    ts = ts or now()
    raised = []
    with connect() as db:
        db.execute("INSERT INTO pulse_checks(target_id,ts,up,latency_ms) VALUES(?,?,?,?)",
                   (target["id"], ts, 1 if up else 0, latency))

        db.execute("DELETE FROM pulse_checks WHERE target_id=? AND ts < ?",
                   (target["id"], (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()))
        st = db.execute("SELECT * FROM pulse_state WHERE target_id=?", (target["id"],)).fetchone()
        status = st["status"] if st else "unknown"
        streak = st["fail_streak"] if st else 0
        since = st["since"] if st else ts
        last_unstable = st["last_unstable_event"] if st else None
        label = f"{target['name']} ({target['host']}{':' + str(target['port']) if target.get('port') else ''})"
        if up:
            streak = 0
            if status == "down":
                raised.append(("info", "pulse_recovered", "Device recovered",
                               f"{label} is reachable again after being down since {since}."))
            if status != "up":
                status, since = "up", ts
        else:
            streak += 1
            if streak >= DOWN_AFTER and status != "down":
                status, since = "down", ts
                raised.append(("high", "pulse_down", "Device unreachable",
                               f"{label} failed {streak} consecutive {target['method'].upper()} checks."))
        recent = [r["up"] for r in db.execute("SELECT up FROM pulse_checks WHERE target_id=? ORDER BY id DESC LIMIT ?",
                                              (target["id"], FLAP_WINDOW))][::-1]
        if status == "up" and len(recent) >= FLAP_WINDOW and _transitions(recent) >= FLAP_THRESHOLD:
            okay = True
            if last_unstable:
                try:
                    okay = (datetime.fromisoformat(ts) - datetime.fromisoformat(last_unstable)).total_seconds() > UNSTABLE_COOLDOWN_S
                except ValueError:
                    pass
            if okay:
                last_unstable = ts
                raised.append(("medium", "pulse_unstable", "Unstable device",
                               f"{label} changed state {_transitions(recent)} times in its last {FLAP_WINDOW} checks."))
        db.execute("INSERT OR REPLACE INTO pulse_state(target_id,status,fail_streak,since,last_unstable_event) VALUES(?,?,?,?,?)",
                   (target["id"], status, streak, since, last_unstable))
    for sev, etype, title, desc in raised:
        add_event(sev, etype, title, desc, device_key=target.get("device_key"), ip=target["host"])
    return [r[1] for r in raised]


def list_targets():
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    out = []
    with connect() as db:
        for t in db.execute("SELECT t.*, s.status, s.fail_streak, s.since FROM pulse_targets t LEFT JOIN pulse_state s ON s.target_id=t.id ORDER BY t.id"):
            d = dict(t)
            row = db.execute("SELECT COUNT(*) n, SUM(up) u, AVG(CASE WHEN up=1 THEN latency_ms END) a FROM pulse_checks WHERE target_id=? AND ts>=?",
                             (t["id"], since)).fetchone()
            last = db.execute("SELECT up,latency_ms,ts FROM pulse_checks WHERE target_id=? ORDER BY id DESC LIMIT 1", (t["id"],)).fetchone()
            spark = [r["latency_ms"] if r["up"] else None for r in db.execute(
                "SELECT up,latency_ms FROM pulse_checks WHERE target_id=? ORDER BY id DESC LIMIT 30", (t["id"],))][::-1]
            d.update({"checks_24h": row["n"], "uptime_24h": round(100.0 * (row["u"] or 0) / row["n"], 2) if row["n"] else None,
                      "avg_latency_ms": round(row["a"], 2) if row["a"] is not None else None,
                      "last_latency_ms": last["latency_ms"] if last else None, "last_check": last["ts"] if last else None,
                      "status": d.get("status") or "unknown", "spark": spark})
            out.append(d)
    return out


def _loop():
    next_due = {}
    pool = ThreadPoolExecutor(max_workers=8)
    while not _stop.is_set():
        with connect() as db:
            targets = [dict(r) for r in db.execute("SELECT * FROM pulse_targets WHERE enabled=1")]
        t_now = time.monotonic()
        due = [t for t in targets if next_due.get(t["id"], 0) <= t_now]
        for t in due:
            next_due[t["id"]] = t_now + t["interval_s"]
        futures = [(t, pool.submit(run_check, t)) for t in due]
        for t, fut in futures:
            try:
                up, lat = fut.result(timeout=20)
            except Exception:
                up, lat = False, None
            try:
                record_result(t, up, lat)
            except Exception:
                pass
        _stop.wait(2)
    pool.shutdown(wait=False)


def start():
    global _thread
    with _lock:
        if _thread and _thread.is_alive():
            return False
        _stop.clear()
        _thread = threading.Thread(target=_loop, name="danet-pulse", daemon=True)
        _thread.start()
    state_set("pulse_running", "1")
    return True


def stop():
    _stop.set()
    state_set("pulse_running", "0")


def running():
    return bool(_thread and _thread.is_alive() and not _stop.is_set())


def autostart():
    if state_get("pulse_running") == "1":
        start()
