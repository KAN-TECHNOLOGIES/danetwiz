from __future__ import annotations
import base64, collections, hashlib, json, os, re, shutil, signal, subprocess, time, urllib.request, urllib.error
from pathlib import Path
import danet_modules as core
from danet_modules import connect, now, run_tool, sudo_prefix

IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,20}$")
BPF_RE = re.compile(r"^[A-Za-z0-9_:. /()-]{0,200}$")
MAX_STORED_CAPTURES = 20


def interfaces():
    rc, out, _ = run_tool(["ip", "-o", "link", "show"], 5)
    names = []
    for line in out.splitlines():
        m = re.match(r"\d+:\s+([^:@\s]+)", line)
        if m:
            names.append(m.group(1))
    return names


def _proto_label(protocols):
    parts = [p for p in (protocols or "").split(":") if p]
    skip = {"data", "eth", "ethertype", "ip", "ipv6", "vlan", "cooked", "sll"}
    for p in reversed(parts):
        if p not in skip:
            return p
    return parts[-1] if parts else "other"


FIELDS = ["ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "frame.len", "frame.protocols", "tcp.dstport", "udp.dstport"]


def summarise_rows(lines, duration):
    protos = collections.Counter(); proto_bytes = collections.Counter()
    pairs = collections.defaultdict(lambda: [0, 0, set()])
    talkers = collections.Counter(); total_pkts = total_bytes = 0
    for line in lines:
        cols = line.rstrip("\n").split("\t")
        cols += [""] * (len(FIELDS) - len(cols))
        src = cols[0] or cols[2]; dst = cols[1] or cols[3]
        try:
            size = int(cols[4] or 0)
        except ValueError:
            size = 0
        proto = _proto_label(cols[5])
        total_pkts += 1; total_bytes += size
        protos[proto] += 1; proto_bytes[proto] += size
        if src and dst:
            rec = pairs[(src, dst)]
            rec[0] += 1; rec[1] += size
            port = cols[6] or cols[7]
            if port and len(rec[2]) < 2000:
                rec[2].add(port)
            talkers[src] += size
    top_pairs = sorted(pairs.items(), key=lambda kv: kv[1][1], reverse=True)[:25]
    observations = []
    for (src, dst), (pk, by, ports) in pairs.items():
        if len(ports) >= 100:
            observations.append(f"{src} contacted {len(ports)} distinct destination ports on {dst} "
                                "(scan-like pattern; verify whether this is expected).")
    seconds = max(1, int(duration or 1))
    return {
        "packets": total_pkts, "bytes": total_bytes,
        "packets_per_sec": round(total_pkts / seconds, 1), "bits_per_sec": round(total_bytes * 8 / seconds),
        "protocols": [{"protocol": p, "packets": c, "bytes": proto_bytes[p]} for p, c in protos.most_common(12)],
        "pairs": [{"src": s, "dst": d, "packets": v[0], "bytes": v[1], "distinct_ports": len(v[2])} for (s, d), v in top_pairs],
        "top_talkers": [{"ip": ip, "bytes": b} for ip, b in talkers.most_common(8)],
        "observations": observations[:10],
    }


_TCPDUMP_RE = re.compile(r"\bIP6? (\S+) > (\S+?): (.*)$")


def _split_port(endpoint):
    host, _, port = endpoint.rpartition(".")
    if host and port.isdigit() and (host.count(".") == 3 or ":" in host):
        return host, port
    return endpoint, ""


def parse_tcpdump_lines(lines):
    rows = []
    for line in lines:
        m = _TCPDUMP_RE.search(line)
        if not m:
            continue
        src, _sp = _split_port(m.group(1))
        dst, dp = _split_port(m.group(2))
        rest = m.group(3)
        size = re.search(r"length (\d+)", rest) or re.search(r"(\d+)$", rest.strip())
        proto = "tcp" if rest.lstrip().lower().startswith("tcp") else ("udp" if rest.lstrip().lower().startswith("udp") else "ip")
        rows.append("\t".join([src, dst, "", "", size.group(1) if size else "0", proto, dp if proto == "tcp" else "", dp if proto == "udp" else ""]))
    return rows


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _prune():
    caps = sorted((core.DATA_DIR / "captures").glob("*.pcap*"), key=lambda p: p.stat().st_mtime)
    with connect() as db:
        pinned = {r["ref_path"] for r in db.execute("SELECT ref_path FROM evidence WHERE kind='pcap' AND ref_path IS NOT NULL")}
    for p in caps[:-MAX_STORED_CAPTURES]:
        if str(p) not in pinned:
            try:
                p.unlink()
            except OSError:
                pass


def capture(iface=None, seconds=15, bpf="", engine="tshark", investigation_id=None):
    seconds = max(5, min(int(seconds), 60))
    if not iface:
        from scope import default_interface
        iface = default_interface()
    if not iface or not IFACE_RE.match(iface) or iface not in interfaces():
        return {"ok": False, "error": "Unknown or invalid capture interface."}
    if not BPF_RE.match(bpf or ""):
        return {"ok": False, "error": "Invalid capture filter."}
    engine = engine if engine in ("tshark", "tcpdump") else "tshark"
    if not shutil.which(engine):
        return {"ok": False, "error": f"{engine} is not installed."}
    path = core.DATA_DIR / "captures" / f"cap_{int(time.time())}_{iface}.pcap"
    path.touch(mode=0o600)
    if engine == "tshark":
        base = ["tshark", "-i", iface, "-a", f"duration:{seconds}", "-w", str(path), "-q"]
        if bpf:
            base += ["-f", bpf]
        rc, out, err = run_tool(base, seconds + 20)
        if rc != 0 and re.search(r"permission|privilege|not permitted", err, re.I):
            rc, out, err = run_tool(sudo_prefix() + base, seconds + 20)
    else:
        base = ["tcpdump", "-i", iface, "-nn", "-U", "-w", str(path)] + (bpf.split() if bpf else [])
        rc, err = _timed_tcpdump(base, seconds)
        if rc != 0 and re.search(r"permission|privilege|not permitted", err, re.I):
            rc, err = _timed_tcpdump(sudo_prefix() + base, seconds)
    if not path.exists() or path.stat().st_size < 24:
        path.unlink(missing_ok=True)
        return {"ok": False, "error": "Capture produced no data. Packet capture needs privileges "
                                      "(dumpcap capability, membership of the wireshark group, or passwordless sudo for the capture tool).",
                "detail": (err or "")[-400:]}
    summary = analyse_pcap(path, seconds)
    digest = _sha256(path)
    with connect() as db:
        cur = db.execute("INSERT INTO traffic_captures(created_at,engine,iface,seconds,packets,bytes,pcap_path,sha256,investigation_id,summary_json) "
                         "VALUES(?,?,?,?,?,?,?,?,?,?)",
                         (now(), engine, iface, seconds, summary["packets"], summary["bytes"], str(path), digest,
                          investigation_id, json.dumps(summary)))
        cap_id = cur.lastrowid
        ts = now()
        db.executemany("INSERT INTO traffic_flows(capture_id,ts,src,dst,proto,packets,bytes) VALUES(?,?,?,?,?,?,?)",
                       [(cap_id, ts, p["src"], p["dst"], "", p["packets"], p["bytes"]) for p in summary["pairs"]])
    for note in summary["observations"]:
        core.add_event("low", "traffic_pattern", "Traffic pattern observed", note)
    _prune()
    return {"ok": True, "capture_id": cap_id, "pcap": str(path), "sha256": digest, "summary": summary}


def _timed_tcpdump(cmd, seconds):
    try:
        proc = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except OSError as exc:
        return -1, str(exc)
    time.sleep(seconds)
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
    try:
        _o, err = proc.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill(); _o, err = proc.communicate()
    return proc.returncode, err or ""


def analyse_pcap(path, seconds):
    if shutil.which("tshark"):
        args = ["tshark", "-r", str(path), "-T", "fields", "-E", "separator=/t"]
        for f in FIELDS:
            args += ["-e", f]
        rc, out, _ = run_tool(args, 60)
        return summarise_rows(out.splitlines(), seconds)
    if shutil.which("tcpdump"):
        rc, out, _ = run_tool(["tcpdump", "-nn", "-q", "-r", str(path)], 60)
        return summarise_rows(parse_tcpdump_lines(out.splitlines()), seconds)
    return summarise_rows([], seconds)


def recent_captures(limit=15):
    with connect() as db:
        rows = [dict(r) for r in db.execute("SELECT id,created_at,engine,iface,seconds,packets,bytes,sha256,investigation_id,summary_json,pcap_path "
                                            "FROM traffic_captures ORDER BY id DESC LIMIT ?", (limit,))]
    for r in rows:
        r["summary"] = json.loads(r.pop("summary_json") or "{}")
        r["pcap_name"] = os.path.basename(r.pop("pcap_path") or "")
    return rows


def ntopng_config():
    return {"url": os.environ.get("NTOPNG_URL", "http://127.0.0.1:3000").rstrip("/"),
            "user": os.environ.get("NTOPNG_USER", ""), "password": os.environ.get("NTOPNG_PASSWORD", ""),
            "token": os.environ.get("NTOPNG_TOKEN", "")}


def _ntopng_get(path):
    cfg = ntopng_config()
    req = urllib.request.Request(cfg["url"] + path)
    if cfg["token"]:
        req.add_header("Authorization", "Token " + cfg["token"])
    elif cfg["user"]:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{cfg['user']}:{cfg['password']}".encode()).decode())
    with urllib.request.urlopen(req, timeout=6) as resp:
        return json.loads(resp.read(1_000_000).decode("utf-8", "replace"))


def ntopng_status():
    cfg = ntopng_config()
    info = {"url": cfg["url"], "installed": bool(shutil.which("ntopng")), "reachable": False,
            "authenticated": bool(cfg["token"] or cfg["user"])}
    try:
        data = _ntopng_get("/lua/rest/v2/get/interface/data.lua?ifid=0")
        info["reachable"] = True
        rsp = data.get("rsp") or {}
        info["interface"] = {k: rsp.get(k) for k in ("ifname", "speed", "num_hosts", "num_flows", "num_local_hosts",
                                                     "throughput_bps", "throughput_pps", "bytes", "packets", "drops") if k in rsp}
    except urllib.error.HTTPError as exc:
        info["reachable"] = True
        info["error"] = f"ntopng answered HTTP {exc.code}" + (" (set NTOPNG_USER/NTOPNG_PASSWORD or NTOPNG_TOKEN in .env)" if exc.code in (401, 403) else "")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        info["error"] = f"ntopng not reachable at {cfg['url']}"
    return info
