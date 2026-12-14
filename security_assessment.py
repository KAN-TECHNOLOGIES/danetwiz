import re
import json
from pathlib import Path
from datetime import datetime, timezone


SERVICE_RULES = {
    21: ("FTP service exposed", "high",
         "FTP commonly transmits credentials and data without encryption. Confirm whether FTPS/SFTP is available; disable FTP or restrict it to a trusted management segment."),
    23: ("Telnet service exposed", "high",
         "Telnet is plaintext and should normally be disabled. Replace it with SSH and restrict management access."),
    80: ("HTTP service exposed", "info",
         "HTTP does not encrypt application traffic. Determine whether this is an intentional public service; use HTTPS for login pages and sensitive data."),
    445: ("SMB service exposed", "medium",
          "SMB is a high-value lateral-movement surface. Restrict it to trusted hosts, disable SMBv1 where present, and keep the host patched."),
    3389: ("Remote Desktop exposed", "medium",
           "Restrict RDP to a VPN or management subnet, enforce Network Level Authentication and MFA where supported, and keep the host patched."),
    5900: ("VNC service exposed", "medium",
           "Restrict VNC to trusted management hosts or a VPN; require strong authentication and encrypted transport."),
    6379: ("Redis service exposed", "high",
           "Redis should not be exposed to untrusted networks. Bind it to trusted interfaces, enable authentication/ACLs, and firewall the port."),
    27017: ("MongoDB service exposed", "high",
            "Restrict MongoDB to trusted application hosts, enable authentication, and verify network binding and access controls."),
    3306: ("MySQL service exposed", "medium",
           "Restrict database access to application/administrator hosts; use least-privilege accounts and encrypted connections."),
    5432: ("PostgreSQL service exposed", "medium",
           "Restrict database access to application/administrator hosts; review pg_hba.conf and require encrypted connections."),
    8080: ("Alternate HTTP service exposed", "info",
           "Identify the application and confirm whether it should be reachable from this subnet. Protect administrative consoles with HTTPS and authentication."),
    8443: ("Alternate HTTPS/admin service exposed", "info",
           "Identify the application and confirm that its TLS and authentication settings are current."),
}


def _finding(device, title, severity, evidence, remediation, confidence="medium",
             kind="exposure"):
    return {
        "id": f"{device.get('ip','unknown')}:{title.lower().replace(' ','-')}",
        "ip": device.get("ip"),
        "device": device.get("hostname") or device.get("vendor") or "Unknown device",
        "title": title,
        "severity": severity,
        "type": kind,
        "evidence": evidence,
        "confidence": confidence,
        "status": "needs_verification",
        "remediation": remediation,
    }


def _load_vulnerability_feed():
    from paths import data_dir, resource_dir

    for feed_path in (data_dir() / "vulnerability_feed.json", resource_dir() / "data" / "vulnerability_feed.json"):
        try:
            data = json.loads(feed_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            continue
    return []


def assess_device(device, vulnerability_feed=None):
    findings = []
    vulnerability_feed = vulnerability_feed if vulnerability_feed is not None else _load_vulnerability_feed()
    ports = [p for p in (device.get("ports") or []) if isinstance(p, dict)]
    for item in ports:
        if str(item.get("proto", "tcp")).lower() != "tcp":
            continue
        try:
            port = int(item.get("port"))
        except (TypeError, ValueError):
            continue
        if port in SERVICE_RULES:
            title, severity, remediation = SERVICE_RULES[port]
            service = item.get("service") or "service not identified"
            version = item.get("version")
            evidence = f"TCP/{port} reported open; service={service}"
            if version:
                evidence += f"; version={version}"
            findings.append(_finding(
                device, title, severity, evidence, remediation,
                confidence="high" if item.get("service") else "medium"
            ))


        product = (item.get("product") or "").strip().lower()
        version = (item.get("version") or "").strip()
        for record in vulnerability_feed:
            feed_product = str(record.get("product") or "").strip().lower()
            affected = [str(v).strip() for v in record.get("affected_versions", [])]
            severity = str(record.get("severity", "medium")).lower()
            if product and feed_product and product == feed_product and version and version in affected and severity in {"critical", "high", "medium", "low", "info"}:
                findings.append(_finding(
                    device,
                    f"{record.get('cve', 'CVE record')} — {record.get('summary', 'Known vulnerability')}",
                    severity,
                    f"Nmap product={item.get('product')}; version={version}; exact local-feed match",
                    record.get("remediation") or "Consult the vendor advisory and apply the vendor-supported security update.",
                    confidence="high", kind="cve_match"
                ))
        if port == 23 and not any(f["title"] == "Telnet service exposed" for f in findings):
            findings.append(_finding(
                device, "Telnet service exposed", "high", "TCP/23 reported open",
                "Disable Telnet and use SSH over a restricted management network."
            ))

    if device.get("smbv1_supported") is True:
        findings.append(_finding(
            device, "SMBv1 protocol supported", "high",
            "Nmap smb-protocols NSE check identified the SMBv1 dialect (NT LM 0.12)",
            "Disable SMBv1 on the device, require SMB2/SMB3, restrict TCP/445 to trusted hosts, and verify application compatibility before changing production systems.",
            confidence="high", kind="protocol_configuration"
        ))


    for item in ports:
        banner = " ".join(str(item.get(k) or "") for k in ("product", "version", "service")).lower()
        if re.search(r"\bopenssh[_ ]([1-6]\.\d+)", banner):
            findings.append(_finding(
                device, "Potentially outdated OpenSSH version", "medium",
                f"Service banner: {banner[:160]}",
                "Verify the installed OpenSSH package against the vendor security advisory and upgrade through the operating-system package manager.",
                confidence="low", kind="version_review"
            ))
    return findings


def assess_network(scan_data):
    devices = (scan_data.get("lan") or {}).get("devices") or []
    findings = []
    feed = _load_vulnerability_feed()
    for device in devices:
        findings.extend(assess_device(device, feed))
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "method": "non_exploitative_service_exposure_review",
        "scope": (scan_data.get("lan") or {}).get("subnet"),
        "device_count": len(devices),
        "finding_count": len(findings),
        "severity_counts": counts,
        "findings": findings,
        "limitations": [
            "An exposed port is not proof of a vulnerability.",
            "Service banners can be missing, altered, or inaccurate.",
            "CVE matches require an exact product/version match in the operator-maintained local vulnerability feed.",
            "No exploit, credential guessing, or disruptive validation is performed."
        ]
    }
