from __future__ import annotations
import hashlib, json, os
from pathlib import Path
import danet_modules as core
from danet_modules import connect, now

KINDS = {"pcap", "log", "note", "alert"}


def _allowed_roots():
    roots = [Path(core.DATA_DIR).resolve()]
    for env in ("DANET_SURICATA_EVE", "DANET_ZEEK_LOGS"):
        v = os.environ.get(env)
        if v:
            roots.append(Path(v).resolve().parent if Path(v).is_file() or v.endswith(".json") else Path(v).resolve())
    roots += [Path("/var/log/suricata"), Path("/var/log/zeek"), Path("/opt/zeek/logs")]
    return roots


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def add_evidence(kind, title, ref_path=None, investigation_id=None, meta=None):
    if kind not in KINDS:
        raise ValueError("Evidence kind must be pcap, log, note or alert.")
    title = (title or "").strip()[:200]
    if not title:
        raise ValueError("Give the evidence a title.")
    digest = size = None
    resolved = None
    if ref_path:
        p = Path(ref_path).resolve()
        if not any(p == r or r in p.parents for r in _allowed_roots()):
            raise ValueError("Evidence files must live under DANET's data directory or the Suricata/Zeek log directories.")
        if not p.is_file():
            raise ValueError("That evidence file does not exist.")
        digest, size, resolved = _sha256(p), p.stat().st_size, str(p)
    with connect() as db:
        if investigation_id is not None and not db.execute("SELECT 1 FROM investigations WHERE id=?", (investigation_id,)).fetchone():
            raise ValueError("Unknown investigation.")
        cur = db.execute("INSERT INTO evidence(created_at,investigation_id,kind,title,ref_path,sha256,size,meta_json) VALUES(?,?,?,?,?,?,?,?)",
                         (now(), investigation_id, kind, title, resolved, digest, size, json.dumps(meta or {}, default=str)))
        return cur.lastrowid


def verify(evidence_id):
    with connect() as db:
        row = db.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row or not row["ref_path"]:
        return {"ok": False, "error": "No file is attached to this evidence item."}
    if not os.path.isfile(row["ref_path"]):
        return {"ok": True, "intact": False, "reason": "file missing"}
    return {"ok": True, "intact": _sha256(row["ref_path"]) == row["sha256"]}


def list_evidence(investigation_id=None, limit=100):
    q, args = "SELECT * FROM evidence", []
    if investigation_id is not None:
        q += " WHERE investigation_id=?"; args.append(investigation_id)
    q += " ORDER BY id DESC LIMIT ?"; args.append(limit)
    with connect() as db:
        rows = [dict(r) for r in db.execute(q, args)]
    for r in rows:
        r["meta"] = json.loads(r.pop("meta_json") or "{}")
        r["file"] = os.path.basename(r["ref_path"]) if r["ref_path"] else None
        r.pop("ref_path", None)
    return rows


def timeline(ip=None, investigation_id=None, since=None, limit=300):
    items = []
    like = f"%{ip}%" if ip else None
    with connect() as db:
        q = "SELECT created_at,severity,event_type,title,description,ip FROM network_events"
        args = []
        if ip:
            q += " WHERE ip=? OR description LIKE ?"; args += [ip, like]
        for r in db.execute(q + " ORDER BY id DESC LIMIT 400", args):
            items.append({"ts": r["created_at"], "source": "event", "severity": r["severity"], "title": r["title"], "detail": r["description"]})
        q = "SELECT ts,source,signature,severity,src_ip,dst_ip FROM threat_alerts"
        args = []
        if ip:
            q += " WHERE src_ip=? OR dst_ip=?"; args += [ip, ip]
        for r in db.execute(q + " ORDER BY id DESC LIMIT 300", args):
            items.append({"ts": r["ts"], "source": r["source"], "severity": r["severity"], "title": r["signature"] or "alert",
                          "detail": f"{r['src_ip']} → {r['dst_ip']}"})
        if not ip:
            for r in db.execute("SELECT created_at,iface,packets,bytes,sha256,investigation_id FROM traffic_captures ORDER BY id DESC LIMIT 50"):
                if investigation_id is None or r["investigation_id"] == investigation_id:
                    items.append({"ts": r["created_at"], "source": "capture", "severity": "info", "title": f"Packet capture on {r['iface']}",
                                  "detail": f"{r['packets']} packets · {r['bytes']} bytes · sha256 {str(r['sha256'])[:12]}…"})
        else:
            for r in db.execute("SELECT c.created_at,c.iface,f.bytes,f.src,f.dst FROM traffic_flows f JOIN traffic_captures c ON c.id=f.capture_id "
                                "WHERE f.src=? OR f.dst=? ORDER BY f.id DESC LIMIT 40", (ip, ip)):
                items.append({"ts": r["created_at"], "source": "capture", "severity": "info", "title": f"Traffic {r['src']} → {r['dst']}",
                              "detail": f"{r['bytes']} bytes on {r['iface']}"})
        eq = "SELECT created_at,kind,title,sha256,investigation_id FROM evidence"
        eargs = []
        if investigation_id is not None:
            eq += " WHERE investigation_id=?"; eargs.append(investigation_id)
        for r in db.execute(eq + " ORDER BY id DESC LIMIT 100", eargs):
            items.append({"ts": r["created_at"], "source": "evidence", "severity": "info", "title": f"Evidence ({r['kind']}): {r['title']}",
                          "detail": (f"sha256 {r['sha256'][:12]}…" if r["sha256"] else "")})
        qi = "SELECT id,title,created_at,actions_json FROM investigations"
        qargs = []
        if investigation_id is not None:
            qi += " WHERE id=?"; qargs.append(investigation_id)
        for r in db.execute(qi, qargs):
            items.append({"ts": r["created_at"], "source": "case", "severity": "info", "title": f"Investigation opened: {r['title']}", "detail": ""})
            for a in json.loads(r["actions_json"] or "[]"):
                items.append({"ts": a.get("at"), "source": "case", "severity": "info", "title": "Case action", "detail": a.get("action", "")})
    items = [i for i in items if i["ts"] and (not since or str(i["ts"]) >= since)]
    items.sort(key=lambda i: str(i["ts"]), reverse=True)
    return items[:limit]


def case_bundle(investigation_id):
    with connect() as db:
        inv = db.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
    if not inv:
        return None
    inv = dict(inv)
    inv["evidence_blob"] = json.loads(inv.pop("evidence_json") or "{}")
    inv["actions"] = json.loads(inv.pop("actions_json") or "[]")
    target = inv.get("target")
    ip = target if target and target.replace(".", "").isdigit() else None
    return {"exported_at": now(), "investigation": inv, "evidence": list_evidence(investigation_id),
            "timeline": timeline(ip=ip, investigation_id=investigation_id)}
