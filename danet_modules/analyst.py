from __future__ import annotations
import json, re
import ai_providers
import danet_modules as core
from danet_modules import connect
from . import threat, traffic, pulse, infra, diagnostics, forensics, device_intel

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def snapshot(max_chars=9000):
    snap = {}
    with connect() as db:
        row = db.execute("SELECT created_at,data_json,security_json FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        events = [dict(r) for r in db.execute("SELECT created_at,severity,event_type,title,ip FROM network_events ORDER BY id DESC LIMIT 15")]
    if row:
        data = json.loads(row["data_json"] or "{}"); sec = json.loads(row["security_json"] or "{}")
        devs = (data.get("lan") or {}).get("devices") or []
        snap["discovery"] = {"scan_time": row["created_at"], "devices": len(devs),
                             "inventory": [{"ip": d.get("ip"), "mac": d.get("mac"), "host": d.get("hostname"), "vendor": d.get("vendor"),
                                            "ports": [p.get("port") for p in (d.get("ports") or []) if isinstance(p, dict)][:8]} for d in devs[:25]],
                             "findings": [{"title": f.get("title"), "sev": f.get("severity"), "ip": f.get("ip")} for f in (sec.get("findings") or [])[:10]]}
    snap["recent_events"] = events
    snap["pulse"] = [{"name": t["name"], "host": t["host"], "status": t["status"], "uptime_24h": t["uptime_24h"], "avg_ms": t["avg_latency_ms"]}
                     for t in pulse.list_targets()][:20]
    snap["threat_alerts"] = [{"ts": a["ts"], "src": a["source"], "sig": a["signature"], "sev": a["severity"], "from": a["src_ip"], "to": a["dst_ip"]}
                             for a in threat.recent_alerts(15)]
    caps = traffic.recent_captures(2)
    if caps:
        c = caps[0]; s = c["summary"]
        snap["traffic"] = {"captured_at": c["created_at"], "iface": c["iface"], "seconds": c["seconds"], "packets": s.get("packets"),
                           "pps": s.get("packets_per_sec"), "bps": s.get("bits_per_sec"), "protocols": s.get("protocols", [])[:6],
                           "top_pairs": s.get("pairs", [])[:6], "observations": s.get("observations")}
    snap["snmp"] = []
    for t in infra.list_targets()[:6]:
        lp = t.get("last_poll")
        if lp and lp.get("ok"):
            snap["snmp"].append({"name": t["name"], "host": t["host"], "polled": lp["polled_at"], "uptime_s": lp["system"].get("uptime_s"),
                                 "host_metrics": lp.get("host"),
                                 "interfaces": [i for i in lp["interfaces"] if i["status"] != "up" or (i.get("utilisation_pct") or 0) > 20][:8]})
    runs = diagnostics.recent_runs(2)
    if runs:
        snap["mtr"] = [{"target": r["target"], "at": r["created_at"], "findings": r["result"].get("findings")} for r in runs]
    z = threat.zeek_protocol_summary()
    if z.get("available"):
        snap["zeek"] = {k: z[k] for k in ("services", "dns_queries", "tls_server_names")}
    text = json.dumps(snap, default=str, ensure_ascii=False)
    while len(text) > max_chars and snap.get("snmp"):
        snap["snmp"] = snap["snmp"][:-1]; text = json.dumps(snap, default=str, ensure_ascii=False)
    if len(text) > max_chars:
        for key in ("zeek", "mtr", "snmp", "traffic"):
            snap.pop(key, None)
            if len(json.dumps(snap, default=str, ensure_ascii=False)) <= max_chars:
                break
    return snap


SYSTEM = """You are the DANET AI Network Analyst for a lab/defensive network tool.
Answer ONLY from the DATA block (collected by DANET's own modules) and the conversation.
Rules:
- Never invent devices, IPs, alerts, measurements or tool output. If the data needed is absent, say exactly what is missing and which DANET module would collect it (Discovery scan, Traffic capture, Threat Detection, Network Pulse, Infrastructure SNMP poll, Diagnostics MTR).
- Correlate across modules when it helps (for example an alert whose source IP is also a device with changed open ports, or a pulse outage that coincides with interface errors).
- Cite the module in brackets after each claim, e.g. [Pulse], [Threats], [Traffic], [SNMP], [MTR], [Discovery], [Forensics].
- An alert or open port is an indicator, not proof of compromise. State confidence and the safest next verification step.
- Be concise. Prefer short paragraphs or a few bullets."""


def focus_data(question):
    extra = {}
    for ip in list(dict.fromkeys(IP_RE.findall(question)))[:3]:
        with connect() as db:
            row = db.execute("SELECT device_key FROM device_profiles WHERE ip=? ORDER BY last_seen DESC LIMIT 1", (ip,)).fetchone()
        entry = {"timeline": forensics.timeline(ip=ip, limit=25)}
        if row:
            story = device_intel.device_story(row["device_key"])
            if story:
                story["profile"].pop("device", None)
                entry["device"] = story
        extra[ip] = entry
    return extra


def ask(question, history=None):
    question = (question or "").strip()[:2000]
    if not question:
        raise ValueError("Ask a question about your network data.")
    data = {"modules": snapshot(7000), "focus": focus_data(question)}
    convo = "\n".join(f"{m['role']}: {m['content']}" for m in (history or [])[-6:])
    prompt = f"DATA:\n{json.dumps(data, default=str, ensure_ascii=False)[:12000]}\n\nConversation so far:\n{convo}\n\nQuestion: {question}"
    text, provider = ai_providers.complete([{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
                                           temperature=0.15, max_tokens=900)
    return {"answer": text, "provider": provider, "model": ai_providers.model_name(provider)}


def investigation_summary(ident, save=False):
    bundle = forensics.case_bundle(ident)
    if not bundle:
        raise ValueError("Unknown investigation.")
    compact = {"investigation": {k: bundle["investigation"][k] for k in ("title", "target", "status", "summary", "actions")},
               "evidence": [{k: e[k] for k in ("kind", "title", "sha256", "created_at")} for e in bundle["evidence"][:30]],
               "timeline": bundle["timeline"][:60]}
    prompt = ("Write an investigation summary for the case below using ONLY this data. Sections: What was observed; Evidence held; "
              "Timeline highlights; Gaps / what is not yet proven; Recommended next steps. Keep under 250 words.\n\n"
              + json.dumps(compact, default=str, ensure_ascii=False)[:12000])
    text, provider = ai_providers.complete([{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
                                           temperature=0.15, max_tokens=800)
    if save:
        from intelligence import update_investigation
        update_investigation(core.DB_PATH, ident, action=f"AI summary ({provider}): {text}"[:2000])
    return {"summary": text, "provider": provider}
