from __future__ import annotations
import json
from danet_modules import connect


def _devices(data_json):
    try:
        return ((json.loads(data_json or "{}").get("lan") or {}).get("devices")) or []
    except ValueError:
        return []


def _key(d):
    return (d.get("mac") or d.get("ip") or "").lower()


def scan_history(limit=20):
    with connect() as db:
        rows = db.execute("SELECT id,created_at,data_json FROM scans ORDER BY id DESC LIMIT ?", (limit + 1,)).fetchall()
    scans = []
    for r in rows:
        devs = _devices(r["data_json"])
        scans.append({"id": r["id"], "created_at": r["created_at"], "devices": devs})
    out = []
    for i, s in enumerate(scans[:limit]):
        prev = scans[i + 1] if i + 1 < len(scans) else None
        cur_keys = {_key(d): d for d in s["devices"] if _key(d)}
        prev_keys = {_key(d) for d in prev["devices"]} if prev else set()
        new = [cur_keys[k] for k in cur_keys if prev and k not in prev_keys]
        gone = [k for k in prev_keys if prev and k not in cur_keys]
        services = sum(len(d.get("ports") or []) for d in s["devices"])
        out.append({"id": s["id"], "created_at": s["created_at"], "device_count": len(s["devices"]), "open_services": services,
                    "new_devices": [{"ip": d.get("ip"), "mac": d.get("mac"), "vendor": d.get("vendor"), "hostname": d.get("hostname")} for d in new],
                    "missing_devices": gone})
    return out


def never_seen_again(days=14):
    with connect() as db:
        rows = db.execute("SELECT device_key,ip,mac,hostname,vendor,last_seen FROM device_profiles "
                          "WHERE last_seen < datetime('now', ?) ORDER BY last_seen DESC LIMIT 50", (f"-{int(days)} days",)).fetchall()
    return [dict(r) for r in rows]
