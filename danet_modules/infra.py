from __future__ import annotations
import ipaddress, json, re, shutil, time
import danet_modules as core
from danet_modules import connect, now, run_tool

OID = {
    "sysDescr": "1.3.6.1.2.1.1.1.0", "sysUpTime": "1.3.6.1.2.1.1.3.0", "sysName": "1.3.6.1.2.1.1.5.0",
    "sysLocation": "1.3.6.1.2.1.1.6.0",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2", "ifSpeed": "1.3.6.1.2.1.2.2.1.5", "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
    "ifInOctets": "1.3.6.1.2.1.2.2.1.10", "ifOutOctets": "1.3.6.1.2.1.2.2.1.16",
    "ifHCInOctets": "1.3.6.1.2.1.31.1.1.1.6", "ifHCOutOctets": "1.3.6.1.2.1.31.1.1.1.10",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "hrProcessorLoad": "1.3.6.1.2.1.25.3.3.1.2",
    "memTotalReal": "1.3.6.1.4.1.2021.4.5.0", "memAvailReal": "1.3.6.1.4.1.2021.4.6.0",
    "laLoad1": "1.3.6.1.4.1.2021.10.1.3.1",
}
OPER = {"1": "up", "2": "down", "3": "testing", "4": "unknown", "5": "dormant", "6": "notPresent", "7": "lowerLayerDown"}
SAFE = re.compile(r"^[\x21-\x7e]{1,64}$")
V3_LEVELS = {"noAuthNoPriv", "authNoPriv", "authPriv"}
AUTH = {"MD5", "SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512"}
PRIV = {"DES", "AES", "AES-192", "AES-256"}


def _private_ip(host):
    try:
        a = ipaddress.ip_address(str(host).strip())
    except ValueError:
        raise ValueError("Enter the device's IP address.")
    if not (a.is_private or a.is_loopback or a.is_link_local):
        raise ValueError("SNMP targets must be private, loopback or link-local addresses.")
    return str(a)


def add_target(name, host, version="2c", community="", port=161, v3=None):
    host = _private_ip(host)
    version = str(version)
    if version not in ("1", "2c", "3"):
        raise ValueError("SNMP version must be 1, 2c or 3.")
    port = int(port or 161)
    if not 1 <= port <= 65535:
        raise ValueError("Invalid SNMP port.")
    v3 = v3 or {}
    if version in ("1", "2c"):
        if not SAFE.match(community or ""):
            raise ValueError("Enter the SNMP community string (printable characters, no spaces).")
    else:
        level = v3.get("level", "authPriv")
        if level not in V3_LEVELS or not SAFE.match(v3.get("user", "") or ""):
            raise ValueError("SNMPv3 needs a valid user and security level.")
        if level != "noAuthNoPriv" and (v3.get("auth_proto") not in AUTH or len(v3.get("auth_pass", "")) < 8):
            raise ValueError("SNMPv3 auth protocol/passphrase (8+ chars) required.")
        if level == "authPriv" and (v3.get("priv_proto") not in PRIV or len(v3.get("priv_pass", "")) < 8):
            raise ValueError("SNMPv3 privacy protocol/passphrase (8+ chars) required.")
        v3 = {k: v3.get(k, "") for k in ("level", "user", "auth_proto", "auth_pass", "priv_proto", "priv_pass")}
    with connect() as db:
        cur = db.execute("INSERT INTO snmp_targets(name,host,port,version,community,v3_json,created_at) VALUES(?,?,?,?,?,?,?)",
                         ((name or host)[:80], host, port, version, community if version != "3" else None, json.dumps(v3), now()))
        return cur.lastrowid


def delete_target(tid):
    with connect() as db:
        db.execute("DELETE FROM snmp_samples WHERE target_id=?", (tid,))
        db.execute("DELETE FROM snmp_targets WHERE id=?", (tid,))


def _auth_args(t):
    base = ["-Oqnt", "-t", "2", "-r", "1"]
    if t["version"] in ("1", "2c"):
        return base + [f"-v{t['version']}", "-c", t["community"]]
    v3 = json.loads(t["v3_json"] or "{}")
    args = base + ["-v3", "-l", v3["level"], "-u", v3["user"]]
    if v3["level"] != "noAuthNoPriv":
        args += ["-a", v3["auth_proto"], "-A", v3["auth_pass"]]
    if v3["level"] == "authPriv":
        args += ["-x", v3["priv_proto"], "-X", v3["priv_pass"]]
    return args


def _addr(t):
    return f"udp:{t['host']}:{t['port']}"


def parse_pairs(output):
    pairs = {}
    for line in output.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].startswith("."):
            pairs[parts[0].lstrip(".")] = parts[1].strip().strip('"')
        elif len(parts) == 1 and parts[0].startswith("."):
            pairs[parts[0].lstrip(".")] = ""
    return pairs


def table(pairs, prefix):
    out = {}
    pre = prefix + "."
    for oid, val in pairs.items():
        if oid.startswith(pre):
            out[oid[len(pre):]] = val
    return out


def _num(v):
    m = re.match(r"-?\d+", str(v))
    return int(m.group(0)) if m else None


def compute_rate(prev, cur, dt, hc):
    if prev is None or cur is None or dt <= 0:
        return None
    delta = cur - prev
    if delta < 0:
        delta += (2 ** 64 if hc else 2 ** 32)
    return round(delta * 8 / dt)


def _walk(t, oid):
    tool = "snmpwalk" if t["version"] == "1" else "snmpbulkwalk"
    if not shutil.which(tool):
        tool = "snmpwalk"
    args = [tool] + _auth_args(t) + ([] if tool == "snmpwalk" else ["-Cr25"]) + [_addr(t), oid]
    rc, out, err = run_tool(args, 25)
    return rc, out, err


def poll(tid):
    with connect() as db:
        row = db.execute("SELECT * FROM snmp_targets WHERE id=?", (tid,)).fetchone()
    if not row:
        return {"ok": False, "error": "Unknown SNMP target."}
    t = dict(row)
    if not shutil.which("snmpget"):
        return {"ok": False, "error": "net-snmp tools are missing (sudo apt install snmp)."}
    rc, out, err = run_tool(["snmpget"] + _auth_args(t) + [_addr(t), OID["sysName"], OID["sysDescr"], OID["sysUpTime"], OID["sysLocation"]], 12)
    sysp = parse_pairs(out)
    if rc != 0 and not sysp:
        return {"ok": False, "error": (err or out or "No SNMP response").strip()[-300:]}
    system = {"name": sysp.get(OID["sysName"]), "description": (sysp.get(OID["sysDescr"]) or "")[:300],
              "location": sysp.get(OID["sysLocation"]), "uptime_s": None}
    ticks = _num(sysp.get(OID["sysUpTime"]))
    if ticks is not None:
        system["uptime_s"] = ticks // 100
    walks = {}
    for key in ("ifDescr", "ifOperStatus", "ifSpeed", "ifHighSpeed", "ifHCInOctets", "ifHCOutOctets", "ifInOctets", "ifOutOctets"):
        _rc, o, _e = _walk(t, OID[key])
        walks[key] = table(parse_pairs(o), OID[key])
    ts = time.time()
    hc = bool(walks["ifHCInOctets"])
    ins = walks["ifHCInOctets"] if hc else walks["ifInOctets"]
    outs = walks["ifHCOutOctets"] if hc else walks["ifOutOctets"]
    interfaces = []
    with connect() as db:
        prev_ts = db.execute("SELECT MAX(ts) m FROM snmp_samples WHERE target_id=?", (tid,)).fetchone()["m"]
        prev = {r["ifindex"]: dict(r) for r in db.execute("SELECT * FROM snmp_samples WHERE target_id=? AND ts=?", (tid, prev_ts))} if prev_ts else {}
        for idx, name in walks["ifDescr"].items():
            i_in, i_out = _num(ins.get(idx)), _num(outs.get(idx))
            speed = (_num(walks["ifHighSpeed"].get(idx)) or 0) * 1_000_000 or (_num(walks["ifSpeed"].get(idx)) or 0)
            p = prev.get(int(idx))
            dt = (ts - prev_ts) if prev_ts else 0
            in_bps = compute_rate(p["in_octets"], i_in, dt, hc) if p and p["hc"] == int(hc) else None
            out_bps = compute_rate(p["out_octets"], i_out, dt, hc) if p and p["hc"] == int(hc) else None
            util = round(max(in_bps or 0, out_bps or 0) * 100 / speed, 1) if speed and (in_bps is not None) else None
            interfaces.append({"index": int(idx), "name": name, "status": OPER.get(walks["ifOperStatus"].get(idx, ""), "unknown"),
                               "speed_bps": speed or None, "in_bps": in_bps, "out_bps": out_bps, "utilisation_pct": util})
            if i_in is not None and i_out is not None:
                db.execute("INSERT INTO snmp_samples(target_id,ts,ifindex,in_octets,out_octets,hc) VALUES(?,?,?,?,?,?)",
                           (tid, ts, int(idx), i_in, i_out, int(hc)))
        db.execute("DELETE FROM snmp_samples WHERE target_id=? AND ts < ?", (tid, ts - 86400))

    host_metrics = {}
    rc2, o2, _ = run_tool(["snmpget"] + _auth_args(t) + [_addr(t), OID["memTotalReal"], OID["memAvailReal"], OID["laLoad1"]], 8)
    g = parse_pairs(o2)
    mt, ma = _num(g.get(OID["memTotalReal"])), _num(g.get(OID["memAvailReal"]))
    if mt and ma is not None:
        host_metrics["memory_used_pct"] = round(100 * (mt - ma) / mt, 1)
    if g.get(OID["laLoad1"]):
        host_metrics["load_1m"] = g[OID["laLoad1"]]
    _rc, o3, _e = _walk(t, OID["hrProcessorLoad"])
    cpus = [_num(v) for v in table(parse_pairs(o3), OID["hrProcessorLoad"]).values() if _num(v) is not None]
    if cpus:
        host_metrics["cpu_load_pct"] = round(sum(cpus) / len(cpus), 1)
    result = {"ok": True, "polled_at": now(), "system": system, "interfaces": interfaces, "host": host_metrics,
              "rates_ready": prev_ts is not None}
    with connect() as db:
        db.execute("UPDATE snmp_targets SET last_poll_at=?, last_poll_json=? WHERE id=?", (result["polled_at"], json.dumps(result), tid))
    return result


def list_targets():
    with connect() as db:
        rows = [dict(r) for r in db.execute("SELECT id,name,host,port,version,created_at,last_poll_at,last_poll_json FROM snmp_targets ORDER BY id")]
    for r in rows:
        r["last_poll"] = json.loads(r.pop("last_poll_json") or "null")
    return rows
