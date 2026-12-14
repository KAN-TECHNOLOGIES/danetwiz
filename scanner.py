import subprocess
import re
import json
import os
import shlex
import ipaddress
import html
from scope import local_network, assert_target_allowed, default_gateway, default_interface, IS_WINDOWS, _NO_WINDOW


_SUDO_OK = None


def privileged(cmd):
    global _SUDO_OK
    cmd = list(cmd)
    if IS_WINDOWS:
        return cmd
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return cmd
    if _SUDO_OK is None:
        import shutil
        _SUDO_OK = bool(shutil.which("sudo")) and subprocess.run(
            ["sudo", "-n", "true"], capture_output=True, timeout=5, check=False).returncode == 0
    return ["sudo", "-n"] + cmd if _SUDO_OK else cmd


def run(cmd, timeout=15):
    args = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)
    try:
        r = subprocess.run(args, shell=False, capture_output=True, text=True,
                           timeout=timeout, check=False, creationflags=_NO_WINDOW)
        return r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return ""


def get_gateway_ip():
    return default_gateway()


def get_default_iface():
    return default_interface() or ("Ethernet" if IS_WINDOWS else "eth0")


def ping_stats(host, count=4, timeout=2):
    if IS_WINDOWS:
        out = run(["ping", "-n", str(count), "-w", str(timeout * 1000), host], timeout=count * timeout + 5)
    else:
        out = run(["ping", "-c", str(count), "-W", str(timeout), host])
    if not out:
        return None, 100.0
    loss = re.search(r"(\d+)% (?:packet )?loss", out)
    loss = float(loss.group(1)) if loss else 100.0
    avg = re.search(r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/", out)
    if not avg and IS_WINDOWS:
        avg = re.search(r"Average = (\d+)ms", out)
    avg = float(avg.group(1)) if avg else None
    return avg, loss


def dns_query_time(server=None, domain="google.com"):
    args = ["dig", "+noall", "+stats"]
    if server:
        args.append(f"@{server}")
    args.append(domain)
    out = run(args)
    m = re.search(r"Query time: (\d+) msec", out)
    if m:
        return int(m.group(1))
    if server is None:
        import shutil, socket, time
        if not shutil.which("dig"):
            started = time.monotonic()
            try:
                socket.getaddrinfo(domain, 80)
                return max(1, int((time.monotonic() - started) * 1000))
            except OSError:
                return None
    return None


def guess_subnet(gateway_ip):
    if not gateway_ip:
        return None
    p = gateway_ip.split(".")
    return f"{p[0]}.{p[1]}.{p[2]}.0/24"


def arp_scan_hosts(iface=None, log=None, subnet=None):
    log = log or (lambda _m: None)
    if not subnet:
        raise ValueError("ARP discovery requires an explicit authorized subnet.")
    cmd = privileged(["arp-scan", "--plain", subnet])
    if iface:
        cmd = privileged(["arp-scan", "-I", iface, "--plain", subnet])
    log(f"arp-scan on {iface or 'default'}")
    out = run(cmd, timeout=45)
    hosts = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].count(".") == 3:
            hosts.append({"ip": parts[0], "mac": parts[1],
                          "vendor": " ".join(parts[2:]) if len(parts) > 2 else None})
    log(f"arp-scan found {len(hosts)} hosts")
    return hosts


def vendor_from_mac(mac):
    if not mac:
        return None
    prefix = mac.upper().replace(":", "")[:6]
    try:
        with open("/usr/share/nmap/nmap-mac-prefixes", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.upper().startswith(prefix):
                    parts = line.split(None, 1)
                    return parts[1].strip() if len(parts) > 1 else None
    except OSError:
        pass
    return None


def nmap_host_scan(ip, full_ports=False, scope=None):
    assert_target_allowed(ip, scope)
    args = ["nmap", "-T3", "-F", "-sV", "--version-light", "--script", "smb-protocols", ip, "-oX", "-"]
    cmd = privileged(args)
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if cmd[0] == "sudo" or is_root:
        i = cmd.index("nmap") + 1
        cmd = cmd[:i] + ["-O", "--osscan-guess"] + cmd[i:]
    else:
        cmd = args[:1] + ["-sT"] + args[1:]
    return run(cmd, timeout=90)


def boltscan_host(ip, ports="1-1024", log=None):
    log = log or (lambda _m: None)
    log(f"boltscan {ip} ports={ports}")
    _iface, primary = local_network()
    assert_target_allowed(ip, primary)
    out = run(["boltscan", "-t", ip, "-p", ports, "-sV"], timeout=60)
    if not out:
        return {"error": "boltscan returned nothing or not installed"}
    services = []
    for line in out.splitlines():
        m = re.search(r"(\d+)/(tcp|udp)\s+open\s+(.*)", line)
        if m:
            services.append({
                "port": int(m.group(1)),
                "proto": m.group(2),
                "service": m.group(3).strip(),
            })
    return {"ip": ip, "services": services}


def ping_sweep(subnet, log=None):
    log = log or (lambda _m: None)
    if not subnet:
        return []
    log(f"ping sweep {subnet}")
    network = ipaddress.ip_network(subnet, strict=False)
    if not (network.is_private or network.is_loopback):
        raise ValueError("Only private lab subnets may be scanned.")
    out = run(privileged(["nmap", "-sn", "-T3", str(network), "-oG", "-"]), timeout=90)
    ips = re.findall(r"Host: ([\d.]+)", out) if out else []
    if not ips:
        if IS_WINDOWS:
            arp = run(["arp", "-a"])
            ips = re.findall(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+[0-9a-f-]{17}\s+dynamic", arp, re.I | re.M)
        else:
            arp = run(["ip", "neigh", "show"])
            ips = [l.split()[0] for l in arp.splitlines() if "REACHABLE" in l or "STALE" in l]
    log(f"{len(ips)} live hosts")
    return ips


def enrich_device(ip, arp_entry=None, log=None, scope=None):
    log = log or (lambda _m: None)
    info = {
        "ip": ip,
        "mac": arp_entry.get("mac") if arp_entry else None,
        "vendor": arp_entry.get("vendor") if arp_entry else None,
        "hostname": None,
        "os_guess": None,
        "smbv1_supported": None,
        "ports": [],
    }


    assert_target_allowed(ip, scope)
    host = run(["dig", "+short", "-x", ip])
    if host and not host.startswith(";"):
        info["hostname"] = host.splitlines()[0].rstrip(".")


    xml = nmap_host_scan(ip, full_ports=False, scope=scope)
    if xml:

        mac = re.search(r'addr="([0-9A-F:]+)" addrtype="mac"', xml)
        if mac and not info["mac"]:
            info["mac"] = mac.group(1)
        vendor = re.search(r"<vendor>([^<]+)</vendor>", xml)
        if vendor:
            info["vendor"] = vendor.group(1)
        if not info["vendor"] and info["mac"]:
            info["vendor"] = vendor_from_mac(info["mac"])


        os_m = re.search(r'<osmatch name="([^"]+)" accuracy="(\d+)"', xml)
        if os_m:
            info["os_guess"] = f"{os_m.group(1)} ({os_m.group(2)}%)"


        for block in re.finditer(
            r'<port protocol="(\w+)" portid="(\d+)">(.*?)</port>', xml, re.S
        ):
            body = block.group(3)
            if '<state state="open"' not in body:
                continue
            item = {
                "proto": block.group(1),
                "port": int(block.group(2)),
                "service": None,
                "product": None,
                "version": None,
            }
            service_match = re.search(r'<service\b([^>]*)>', body)
            if service_match:
                attrs = dict(re.findall(r'(\w+)="([^"]*)"', service_match.group(1)))
                item["service"] = attrs.get("name")
                item["product"] = attrs.get("product")
                item["version"] = attrs.get("version")
            info["ports"].append(item)

        smb_script = re.search(
            r'<script id="smb-protocols"[^>]*>(.*?)</script>', xml, re.S
        )
        if smb_script:
            output_attr = re.search(r'output="([^"]*)"', smb_script.group(0))
            output_text = html.unescape(output_attr.group(1)) if output_attr else ""
            body_text = re.sub(r"<[^>]+>", " ", smb_script.group(1))
            smb_text = re.sub(r"\s+", " ", output_text + " " + body_text)
            info["smbv1_supported"] = bool(
                re.search(r"SMBv1|NT LM 0\.12", smb_text, re.I)
            )

    log(f"{ip} mac={info['mac']} vendor={info['vendor']} os={info['os_guess']}")
    return info


def scan_devices(subnet, log=None, max_hosts=40, on_device=None, should_stop=None):
    log = log or (lambda _m: None)
    should_stop = should_stop or (lambda: False)

    iface, primary_network = local_network()
    if not primary_network:
        log("could not determine private connected subnet; device scan skipped")
        return []
    subnet = str(primary_network)
    log(f"authorized local scope: {subnet} on {iface}")
    arp = arp_scan_hosts(iface, log, subnet)
    arp_map = {h["ip"]: h for h in arp}

    ips = ping_sweep(subnet, log) if not arp else [h["ip"] for h in arp]
    if not ips:
        ips = list(arp_map.keys())

    devices = []
    for ip in ips[:max_hosts]:
        try:
            assert_target_allowed(ip, primary_network)
        except ValueError:
            log(f"skipping out-of-scope host {ip}")
            continue
        if should_stop():
            log("scan cancelled by user")
            break
        dev = enrich_device(ip, arp_entry=arp_map.get(ip), log=log, scope=primary_network)
        devices.append(dev)
        if on_device:
            on_device(dev)
    return devices


def scan_network(log=None, on_device=None, should_stop=None):
    log = log or (lambda _m: None)
    should_stop = should_stop or (lambda: False)

    log("resolving gateway")
    gateway = get_gateway_ip()
    log(f"gateway = {gateway}")

    if should_stop():
        return {"cancelled": True}

    log("pinging gateway")
    gw_ms, gw_loss = ping_stats(gateway) if gateway else (None, None)
    log(f"gateway rtt = {gw_ms} ms, loss = {gw_loss}%")

    log("pinging 8.8.8.8")
    inet_ms, inet_loss = ping_stats("8.8.8.8")
    log(f"internet rtt = {inet_ms} ms, loss = {inet_loss}%")

    log("system DNS")
    sys_dns = dns_query_time()
    log(f"system dns = {sys_dns} ms")

    log("cloudflare DNS")
    cf_dns = dns_query_time("1.1.1.1")
    log(f"cloudflare dns = {cf_dns} ms")

    if should_stop():
        return {"cancelled": True}

    iface, connected = local_network()
    subnet = str(connected) if connected else None
    log(f"connected lab subnet = {subnet or 'unavailable'}")
    devices = scan_devices(subnet, log, on_device=on_device, should_stop=should_stop) if subnet else []
    if should_stop():
        return {"cancelled": True}

    return {
        "gateway": {"ip": gateway, "ping_ms": gw_ms, "loss_pct": gw_loss},
        "internet": {"target": "8.8.8.8", "ping_ms": inet_ms, "loss_pct": inet_loss},
        "dns": {"system_ms": sys_dns, "cloudflare_ms": cf_dns},
        "lan": {"subnet": subnet, "devices_online": len(devices), "devices": devices},
    }


def sniff_scapy(iface=None, count=20, bpf="", log=None):
    log = log or (lambda _m: None)
    try:
        from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR
    except ImportError:
        return {"error": "scapy not installed (pip install scapy)"}

    if not iface:
        iface = get_default_iface()
    count = max(1, min(int(count), 200))
    if bpf and (len(bpf) > 200 or not re.fullmatch(r"[A-Za-z0-9_:. /()-]+", bpf)):
        return {"error": "invalid capture filter"}

    log(f"scapy sniff on {iface} count={count} filter='{bpf or 'none'}'")
    try:
        pkts = sniff(iface=iface, count=count, filter=bpf or None, timeout=10)
    except Exception as e:
        return {"error": f"sniff failed: {e}"}

    summary = {"iface": iface, "count": len(pkts), "protocols": {},
               "dns_queries": [], "top_dst_ports": {}}
    for p in pkts:
        if IP in p:
            if TCP in p:
                proto = "TCP"
                summary["top_dst_ports"][p[TCP].dport] = (
                    summary["top_dst_ports"].get(p[TCP].dport, 0) + 1
                )
            elif UDP in p:
                proto = "UDP"
            else:
                proto = str(p[IP].proto)
            summary["protocols"][proto] = summary["protocols"].get(proto, 0) + 1
            if DNS in p and p.haslayer(DNSQR):
                qn = p[DNSQR].qname.decode(errors="replace").rstrip(".")
                if qn and qn not in summary["dns_queries"]:
                    summary["dns_queries"].append(qn)
    return summary


def tshark_fields(iface=None, count=20, bpf="", fields=None, log=None):
    log = log or (lambda _m: None)
    if fields is None:
        fields = ["ip.src", "ip.dst", "tcp.dstport", "dns.qry.name"]
    if not iface:
        iface = get_default_iface()

    safe_fields = [f for f in fields if re.fullmatch(r"[A-Za-z0-9_.]+", f)]
    if not safe_fields:
        return {"error": "no valid tshark fields supplied"}
    cmd = privileged(["tshark", "-i", iface])
    if bpf:
        if len(bpf) > 200 or not re.fullmatch(r"[A-Za-z0-9_:. /()-]+", bpf):
            return {"error": "invalid capture filter"}
        cmd += ["-f", bpf]
    cmd += ["-c", str(max(1, min(int(count), 100))), "-T", "fields"]
    for field in safe_fields:
        cmd += ["-e", field]
    cmd += ["-E", "separator=,"]
    log("tshark capture requested")
    out = run(cmd, timeout=25)
    if not out:
        return {"error": "tshark returned nothing (missing sudo -n tshark or no traffic)"}
    rows = []
    for line in out.splitlines():
        parts = line.split(",")
        if len(parts) >= len(safe_fields):
            rows.append(dict(zip(safe_fields, parts)))
    return {"iface": iface, "count": len(rows), "rows": rows[:30]}


def bettercap_lan(api="http://127.0.0.1:8081", log=None):
    log = log or (lambda _m: None)
    try:
        import urllib.request
        req = urllib.request.Request(f"{api}/api/session/lan")
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read().decode())
    except Exception as e:
        return {"error": f"bettercap not reachable at {api}: {e}"}

    hosts = data.get("hosts", [])
    log(f"bettercap hosts = {len(hosts)}")
    slim = []
    for h in hosts[:40]:
        slim.append({
            "ip": h.get("ipv4") or h.get("ip"),
            "mac": h.get("mac"),
            "name": h.get("hostname"),
            "vendor": h.get("vendor"),
            "seen": h.get("seen"),
        })
    return {"count": len(slim), "hosts": slim}


def snort_alerts(path="/var/log/snort/alert_json.txt", limit=20, log=None):
    log = log or (lambda _m: None)
    if not os.path.exists(path):
        return {"error": f"snort log not found: {path}"}
    alerts = []
    try:
        with open(path, "r") as f:
            lines = f.readlines()[-400:]
    except Exception as e:
        return {"error": f"read failed: {e}"}

    for line in lines:
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "alert" in evt or evt.get("event_type") == "alert":
            alerts.append({
                "src": evt.get("src_addr") or evt.get("src_ip"),
                "dst": evt.get("dst_addr") or evt.get("dst_ip"),
                "msg": (evt.get("alert", {}).get("signature")
                        if isinstance(evt.get("alert"), dict)
                        else evt.get("msg")),
                "severity": (evt.get("alert", {}).get("severity")
                             if isinstance(evt.get("alert"), dict)
                             else evt.get("priority")),
            })
    log(f"snort alerts = {len(alerts)}")
    return {"count": len(alerts), "alerts": alerts[-limit:]}


if __name__ == "__main__":
    print(json.dumps(scan_network(log=print), indent=2))
