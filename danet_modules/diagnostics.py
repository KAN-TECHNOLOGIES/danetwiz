from __future__ import annotations
import ipaddress, json, re, shutil
import danet_modules as core
from danet_modules import connect, now, run_tool

HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def valid_target(target):
    target = (target or "").strip()
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    if HOST_RE.match(target) and not target.startswith("-"):
        return target
    raise ValueError("Enter a valid IP address or hostname.")


def parse_json_report(text):
    data = json.loads(text)
    hubs = (data.get("report") or {}).get("hubs") or []
    out = []
    for h in hubs:
        out.append({"hop": int(h.get("count") or len(out) + 1), "host": h.get("host") or "???",
                    "loss_pct": float(h.get("Loss%") or 0), "sent": int(h.get("Snt") or 0),
                    "last_ms": float(h.get("Last") or 0), "avg_ms": float(h.get("Avg") or 0),
                    "best_ms": float(h.get("Best") or 0), "worst_ms": float(h.get("Wrst") or 0),
                    "stdev_ms": float(h.get("StDev") or 0)})
    return out


_TEXT_HOP = re.compile(r"^\s*(\d+)\.\|?--\s+(\S+)\s+([\d.]+)%?\s+(\d+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)")


def parse_text_report(text):
    hops = []
    for line in text.splitlines():
        m = _TEXT_HOP.match(line)
        if m:
            n, host, loss, snt, last, avg, best, wrst, stdev = m.groups()
            hops.append({"hop": int(n), "host": host, "loss_pct": float(loss), "sent": int(snt), "last_ms": float(last),
                         "avg_ms": float(avg), "best_ms": float(best), "worst_ms": float(wrst), "stdev_ms": float(stdev)})
    return hops


def analyse(hops):
    findings = []
    if not hops:
        return ["No hops were reported."]
    dest = hops[-1]
    if dest["host"] == "???" or dest["loss_pct"] >= 100:
        findings.append("The destination did not answer. It may be down, or it may filter ICMP/UDP probes; try the same test against another host to compare.")
    elif dest["loss_pct"] > 0:
        findings.append(f"End-to-end packet loss is {dest['loss_pct']:.1f}%, which is real loss that users will notice.")
    for i, h in enumerate(hops[:-1]):
        later_loss = max((x["loss_pct"] for x in hops[i + 1:]), default=0)
        if h["loss_pct"] >= 5 and later_loss < 1:
            findings.append(f"Hop {h['hop']} ({h['host']}) shows {h['loss_pct']:.0f}% loss, but later hops are clean, so this is most likely ICMP rate-limiting on that router, not real loss.")
        elif h["loss_pct"] >= 5 and later_loss >= h["loss_pct"] * 0.6:
            findings.append(f"Loss starts at hop {h['hop']} ({h['host']}) and continues to the destination: that hop or the link after it is the likely source.")
            break
    prev = 0.0
    for h in hops:
        if h["avg_ms"] - prev > 50 and h["host"] != "???":
            findings.append(f"Latency jumps by {h['avg_ms'] - prev:.0f} ms at hop {h['hop']} ({h['host']}); a long-distance or congested link sits before this hop.")
            break
        if h["host"] != "???":
            prev = h["avg_ms"]
    if dest["host"] != "???" and dest["stdev_ms"] > max(10, dest["avg_ms"] * 0.5):
        findings.append(f"Latency to the destination is unstable (jitter ±{dest['stdev_ms']:.0f} ms around {dest['avg_ms']:.0f} ms).")
    if not findings:
        findings.append(f"No loss or latency anomalies. Destination averages {dest['avg_ms']:.0f} ms over {len(hops)} hops.")
    return findings


def run_mtr(target, cycles=10):
    try:
        target = valid_target(target)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    if not shutil.which("mtr"):
        return {"ok": False, "error": "mtr is not installed (sudo apt install mtr-tiny)."}
    cycles = max(3, min(int(cycles), 30))
    timeout = cycles * 3 + 30
    rc, out, err = run_tool(["mtr", "--json", "-n", "-c", str(cycles), target], timeout)
    hops = []
    if rc == 0:
        try:
            hops = parse_json_report(out)
        except (ValueError, TypeError):
            hops = []
    if not hops:
        rc, out, err = run_tool(["mtr", "-r", "-w", "-n", "-c", str(cycles), target], timeout)
        hops = parse_text_report(out) if rc == 0 else []
    if not hops:
        return {"ok": False, "error": (err or "mtr returned no data").strip()[-300:]}
    result = {"ok": True, "target": target, "cycles": cycles, "hops": hops, "findings": analyse(hops), "ran_at": now()}
    with connect() as db:
        db.execute("INSERT INTO diag_runs(created_at,tool,target,result_json) VALUES(?,?,?,?)", (now(), "mtr", target, json.dumps(result)))
    dest = hops[-1]
    if dest["loss_pct"] >= 20:
        core.add_event("medium", "mtr_loss", "Packet loss on route", f"MTR to {target}: {dest['loss_pct']:.0f}% loss at the destination.", ip=target if _is_ip(target) else None)
    return result


def _is_ip(v):
    try:
        ipaddress.ip_address(v); return True
    except ValueError:
        return False


def recent_runs(limit=10):
    with connect() as db:
        rows = [dict(r) for r in db.execute("SELECT id,created_at,tool,target,result_json FROM diag_runs ORDER BY id DESC LIMIT ?", (limit,))]
    for r in rows:
        r["result"] = json.loads(r.pop("result_json") or "{}")
    return rows
