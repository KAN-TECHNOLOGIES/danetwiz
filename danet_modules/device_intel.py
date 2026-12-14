from __future__ import annotations
import json
from datetime import datetime, timezone, timedelta
from danet_modules import connect


def device_story(device_key):
    with connect() as db:
        prof = db.execute("SELECT * FROM device_profiles WHERE device_key=?", (device_key,)).fetchone()
        if not prof:
            return None
        obs = [dict(r) for r in db.execute("SELECT observed_at,ip,mac,device_json FROM device_observations WHERE device_key=? ORDER BY id DESC LIMIT 400", (device_key,))]
        ip = prof["ip"]
        pulse = None
        t = db.execute("SELECT id,name,method,port FROM pulse_targets WHERE host=? OR device_key=? LIMIT 1", (ip, device_key)).fetchone()
        if t:
            since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
            r = db.execute("SELECT COUNT(*) n, SUM(up) u, AVG(CASE WHEN up=1 THEN latency_ms END) a FROM pulse_checks WHERE target_id=? AND ts>=?", (t["id"], since)).fetchone()
            st = db.execute("SELECT status,since FROM pulse_state WHERE target_id=?", (t["id"],)).fetchone()
            pulse = {"monitored": True, "status": st["status"] if st else "unknown", "since": st["since"] if st else None,
                     "uptime_24h": round(100.0 * (r["u"] or 0) / r["n"], 2) if r["n"] else None,
                     "avg_latency_ms": round(r["a"], 2) if r["a"] is not None else None}
        comms = [dict(r) for r in db.execute(
            "SELECT CASE WHEN src=? THEN dst ELSE src END peer, SUM(bytes) bytes, SUM(packets) packets, MAX(ts) last_seen, "
            "SUM(CASE WHEN src=? THEN bytes ELSE 0 END) sent, SUM(CASE WHEN dst=? THEN bytes ELSE 0 END) received "
            "FROM traffic_flows WHERE src=? OR dst=? GROUP BY peer ORDER BY bytes DESC LIMIT 15", (ip, ip, ip, ip, ip))] if ip else []
        alerts = [dict(r) for r in db.execute("SELECT ts,source,signature,severity FROM threat_alerts WHERE device_key=? OR src_ip=? OR dst_ip=? ORDER BY id DESC LIMIT 15", (device_key, ip, ip))]
        events = [dict(r) for r in db.execute("SELECT created_at,severity,event_type,title FROM network_events WHERE device_key=? ORDER BY id DESC LIMIT 15", (device_key,))]

    history, last = [], None
    for o in reversed(obs):
        sig = (o["ip"], o["mac"])
        if sig != last:
            history.append({"first_observed": o["observed_at"], "ip": o["ip"], "mac": o["mac"]})
            last = sig
    ports = {}
    for o in obs:
        for p in (json.loads(o["device_json"] or "{}").get("ports") or []):
            if isinstance(p, dict) and p.get("port") is not None:
                key = f"{p['port']}/{p.get('proto', 'tcp')}"
                ports.setdefault(key, {"service": p.get("service"), "first_seen": o["observed_at"], "last_seen": o["observed_at"]})
                ports[key]["first_seen"] = min(ports[key]["first_seen"], o["observed_at"])
                ports[key]["last_seen"] = max(ports[key]["last_seen"], o["observed_at"])
    profile = dict(prof); profile["device"] = json.loads(profile.pop("device_json") or "{}")
    return {"profile": profile, "identity_history": history[-30:], "services_seen": [{"port": k, **v} for k, v in sorted(ports.items())],
            "availability": pulse or {"monitored": False}, "communication": comms, "threat_alerts": alerts, "events": events}
