#!/usr/bin/env python3
from __future__ import annotations
import json, os, shutil, subprocess, sys, tempfile, time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))
REPORT_DIR = ROOT / "data" / "selftest"
REPORT_DIR.mkdir(parents=True, exist_ok=True)
try:
    REPORT_DIR.chmod(0o700)
except OSError:
    pass
stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
report = {"started_at": datetime.now().astimezone().isoformat(), "checks": []}

def emit(status, name, detail=""):
    icon = {"PASS": "[PASS]", "WARN": "[WARN]", "FAIL": "[FAIL]", "INFO": "[....]"}[status]
    line = f"{icon} {name}" + (f": {detail}" if detail else "")
    print(line, flush=True)
    report["checks"].append({"status": status, "name": name, "detail": str(detail)[:1200]})

def command_exists(name):
    return shutil.which(name) is not None

def run_cmd(args, timeout=15):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, p.stdout, p.stderr
    except Exception as exc:
        return 999, "", f"{type(exc).__name__}: {exc}"

print("\n=== BANET COMPLETE LAB TEST ===", flush=True)
print("This runs private-subnet discovery, passive packet capture, local assessments, PCAP analysis and dashboard/API checks.", flush=True)
print("No exploit payloads, password guessing, packet injection or external-subnet scans are performed.\n", flush=True)


for tool in ("nmap", "arp-scan", "tshark", "tcpdump", "snort", "bettercap"):
    emit("PASS" if command_exists(tool) else "WARN", f"Tool {tool}", shutil.which(tool) or "not installed (some checks will be skipped)")


try:
    from scope import local_network
    iface, subnet = local_network()
    if iface and subnet:
        emit("PASS", "Active interface and authorized subnet", f"{iface} / {subnet}")
    else:
        emit("FAIL", "Active interface and authorized subnet", "No connected private IPv4 subnet found; connect to the lab network.")
        iface, subnet = None, None
except Exception as exc:
    emit("FAIL", "Scope detection", f"{type(exc).__name__}: {exc}")
    iface, subnet = None, None


pcap_path = Path(tempfile.gettempdir()) / f"banet-selftest-{stamp}.pcap"
capture_proc = None
if iface and subnet and command_exists("tshark"):
    capture_filter = f"net {subnet}"
    cmd = ["sudo", "-n", "tshark", "-i", iface, "-f", capture_filter,
           "-a", "duration:35", "-w", str(pcap_path)]
    try:
        capture_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        time.sleep(1.2)
        if capture_proc.poll() is None:
            emit("PASS", "TShark live capture started", f"interface={iface}; filter={capture_filter}; max=35 seconds")
        else:
            err = capture_proc.stderr.read()[-700:] if capture_proc.stderr else "capture exited"
            capture_proc = None
            emit("WARN", "TShark live capture", err or "Capture did not start; check sudo permissions.")
    except Exception as exc:
        emit("WARN", "TShark live capture", f"{type(exc).__name__}: {exc}")
else:
    emit("WARN", "TShark live capture", "Skipped: tshark or active private subnet unavailable.")


scan_data = None
security = None
diagnosis = None
try:
    from scanner import scan_network, sniff_scapy, snort_alerts, bettercap_lan
    print("\n--- NETWORK SCAN ---", flush=True)
    scan_data = scan_network(log=lambda m: emit("INFO", "Scanner", m))
    if isinstance(scan_data, dict) and scan_data.get("cancelled"):
        raise RuntimeError("scan was cancelled")
    lan = scan_data.get("lan") or {}
    devices = lan.get("devices") or []
    emit("PASS", "BOTSCAN network discovery", f"subnet={lan.get('subnet')}; devices={len(devices)}")
    emit("INFO", "Network measurements", json.dumps({
        "gateway": scan_data.get("gateway"), "internet": scan_data.get("internet"),
        "dns": scan_data.get("dns")
    }, default=str))
    from security_assessment import assess_network
    security = assess_network(scan_data)
    emit("PASS", "Security assessment engine", f"{security.get('finding_count', 0)} findings; severity={security.get('severity_counts', {})}")
    from diagnoser import diagnose
    diagnosis = diagnose(scan_data, log=lambda m: emit("INFO", "Analyzer", m))
    emit("PASS", "Dashboard rule analyzer", f"{diagnosis.get('key')}: {diagnosis.get('conclusion')}")
except Exception as exc:
    emit("FAIL", "Network scan / assessment pipeline", f"{type(exc).__name__}: {exc}")


try:
    if iface:
        print("\n--- SCAPY PACKET SNIFF ---", flush=True)
        from scanner import sniff_scapy
        sniff_result = sniff_scapy(iface=iface, count=8, bpf=(f"net {subnet}" if subnet else ""), log=lambda m: emit("INFO", "Scapy", m))
        if "error" in sniff_result:
            emit("WARN", "Scapy sniff", sniff_result["error"])
        else:
            emit("PASS", "Scapy sniff", f"captured={sniff_result.get('count')}; protocols={sniff_result.get('protocols')}")
    else:
        emit("WARN", "Scapy sniff", "Skipped; no active interface.")
except Exception as exc:
    emit("WARN", "Scapy sniff", f"{type(exc).__name__}: {exc}")


try:
    from scanner import snort_alerts, bettercap_lan
    snort_result = snort_alerts()
    emit("PASS" if not (isinstance(snort_result, dict) and snort_result.get("error")) else "WARN",
         "Snort integration", json.dumps(snort_result, default=str)[:600])
except Exception as exc:
    emit("WARN", "Snort integration", f"{type(exc).__name__}: {exc}")
try:
    bc_result = bettercap_lan(log=lambda m: emit("INFO", "Bettercap", m))
    emit("PASS" if not (isinstance(bc_result, dict) and bc_result.get("error")) else "WARN",
         "Bettercap integration", json.dumps(bc_result, default=str)[:600])
except Exception as exc:
    emit("WARN", "Bettercap integration", f"{type(exc).__name__}: {exc}")


if capture_proc is not None:
    try:
        capture_proc.wait(timeout=40)
    except subprocess.TimeoutExpired:
        capture_proc.terminate()
        try: capture_proc.wait(timeout=5)
        except subprocess.TimeoutExpired: capture_proc.kill()
    if pcap_path.exists() and pcap_path.stat().st_size > 24:
        size = pcap_path.stat().st_size
        if command_exists("tshark"):
            rc, out, err = run_cmd(["tshark", "-r", str(pcap_path), "-q", "-z", "io,phs"], timeout=30)
            if rc == 0:
                emit("PASS", "Offline TShark PCAP decode", f"{size} bytes; protocol hierarchy extracted")
            else:
                emit("WARN", "Offline TShark PCAP decode", (err or out)[-700:])
        else:
            emit("WARN", "Offline TShark PCAP decode", "tshark unavailable")
    else:
        err = capture_proc.stderr.read()[-700:] if capture_proc.stderr else "No capture data"
        emit("WARN", "PCAP capture output", err or "Capture file empty; generate lab traffic and retry.")
else:
    emit("WARN", "PCAP capture output", "No live capture file was produced.")


try:
    import app as banet_app
    client = banet_app.app.test_client()
    health = client.get("/health")
    emit("PASS" if health.status_code == 200 and health.json.get("ok") else "FAIL",
         "Flask health endpoint", f"HTTP {health.status_code}; {health.json}")
    integ = client.get("/api/integrations")
    if integ.status_code == 200:
        emit("PASS", "Integration status API", json.dumps(integ.json, default=str))
    else:
        emit("FAIL", "Integration status API", f"HTTP {integ.status_code}")

    if scan_data is not None and security is not None and diagnosis is not None:
        banet_app.save_scan(scan_data, diagnosis, security)
        from intelligence import record_scan
        intelligence = record_scan(banet_app.DB_FILE, scan_data, security)
        with banet_app.LOCK:
            banet_app.SCAN_HISTORY.append({
                "created_at": datetime.now().astimezone().isoformat(),
                "data": scan_data, "result": diagnosis, "security": security
            })
        emit("PASS", "Scan persistence", f"saved; intelligence={intelligence}")
    dash = client.get("/api/dashboard")
    sec = client.get("/api/security")
    emit("PASS" if dash.status_code == 200 else "FAIL", "Dashboard data API",
         f"HTTP {dash.status_code}; has_scan={dash.json.get('has_scan')}; devices={dash.json.get('device_count')}")
    emit("PASS" if sec.status_code == 200 else "FAIL", "Security findings API",
         f"HTTP {sec.status_code}; findings={sec.json.get('finding_count')}")


    if pcap_path.exists() and pcap_path.stat().st_size > 24:
        with pcap_path.open("rb") as fh:
            response = client.post("/api/pcap", data={"file": (fh, "banet-selftest.pcap")},
                                   content_type="multipart/form-data")
        if response.status_code == 200 and response.json.get("ok"):
            analysis = response.json.get("analysis", {})
            emit("PASS", "Dashboard PCAP upload/API", f"investigation={response.json.get('investigation_id')}; observed_ips={analysis.get('observed_ip_count')}")
        else:
            emit("WARN", "Dashboard PCAP upload/API", f"HTTP {response.status_code}; {response.json}")
    else:
        emit("WARN", "Dashboard PCAP upload/API", "Skipped; no usable PCAP capture.")


    try:
        chat = client.post("/chat", json={"q": "Reply with exactly: BANET API TEST OK"})
        if chat.status_code == 200:
            emit("PASS", "Groq-backed chat API", str(chat.json.get("reply", ""))[:350])
        elif chat.status_code == 503:
            emit("FAIL", "Groq-backed chat API", str(chat.json.get("reply", ""))[:500])
        else:
            emit("WARN", "Groq-backed chat API", f"HTTP {chat.status_code}; {chat.json}")
    except Exception as exc:
        emit("WARN", "Groq-backed chat API", f"{type(exc).__name__}: {exc}")
except Exception as exc:
    emit("FAIL", "Flask/API integration test", f"{type(exc).__name__}: {exc}")

report["finished_at"] = datetime.now().astimezone().isoformat()
report_path = REPORT_DIR / f"full-test-{stamp}.json"
report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
try: report_path.chmod(0o600)
except OSError: pass

passed = sum(x["status"] == "PASS" for x in report["checks"])
warned = sum(x["status"] == "WARN" for x in report["checks"])
failed = sum(x["status"] == "FAIL" for x in report["checks"])
print("\n=== BANET TEST SUMMARY ===")
print(f"PASS: {passed} | WARN: {warned} | FAIL: {failed}")
print(f"Detailed report: {report_path}")
print("A WARN means an optional integration is absent or a permission/dependency needs attention.")
print("A FAIL identifies a core check that needs repair.")
sys.exit(1 if failed else 0)
