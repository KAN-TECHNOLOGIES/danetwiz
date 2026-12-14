import datetime
import socket
import ssl
import urllib.request
import urllib.error

OUTDATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS is not set; browsers will accept this site over plain HTTP.",
    "content-security-policy": "No Content-Security-Policy header; limited defence against injected content.",
    "x-frame-options": "No X-Frame-Options/frame-ancestors protection against clickjacking.",
    "x-content-type-options": "No X-Content-Type-Options; browsers may MIME-sniff responses.",
    "referrer-policy": "No Referrer-Policy; referrer data may leak to third parties by default.",
}


def _allowed(target, primary_scope):
    from scope import assert_target_allowed
    assert_target_allowed(target, primary_scope)


def _certificate_report(target, port, timeout=4.0):
    ctx = ssl.create_default_context()


    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((target, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=target) as tls:
            protocol = tls.version()
            der = tls.getpeercert(binary_form=True)
            cipher = tls.cipher()
    cert_text = {}
    not_after = None
    try:
        import OpenSSL.crypto as _unused
    except Exception:
        pass

    try:
        ctx_verify = ssl.create_default_context()
        ctx_verify.check_hostname = False
        ctx_verify.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target, port), timeout=timeout) as raw2:
            with ctx_verify.wrap_socket(raw2, server_hostname=target) as tls2:
                cert_text = tls2.getpeercert() or {}
    except Exception:
        cert_text = {}
    if cert_text.get("notAfter"):
        try:
            not_after = datetime.datetime.strptime(cert_text["notAfter"], "%b %d %H:%M:%S %Y %Z")
        except ValueError:
            not_after = None
    days_remaining = (not_after - datetime.datetime.utcnow()).days if not_after else None
    sans = [v for k, v in cert_text.get("subjectAltName", []) if k == "DNS"]
    subject = dict(x[0] for x in cert_text.get("subject", [])) if cert_text.get("subject") else {}
    return {
        "protocol": protocol,
        "cipher": cipher[0] if cipher else None,
        "subject_cn": subject.get("commonName"),
        "subject_alt_names": sans,
        "not_after": cert_text.get("notAfter"),
        "days_remaining": days_remaining,
        "der_length": len(der) if der else 0,
    }


def _http_headers(url, timeout=4.0):
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "BANET-Lab-TLS-Audit/1.0"})
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=timeout, context=ctx if url.startswith("https") else None) as resp:
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.geturl()


def audit_target(target, primary_scope, https_port=443, http_port=80):
    _allowed(target, primary_scope)
    findings = []
    evidence = {"target": target, "https_port": https_port, "http_port": http_port}


    try:
        cert = _certificate_report(target, https_port)
        evidence["certificate"] = cert
        if cert["protocol"] in OUTDATED_PROTOCOLS:
            findings.append({
                "check": "tls_protocol_version", "severity": "high", "status": "observed",
                "evidence": f"Server negotiated {cert['protocol']}.",
                "impact": "Outdated TLS/SSL protocol versions carry known weaknesses. Disable them and require TLS 1.2+.",
            })
        else:
            findings.append({
                "check": "tls_protocol_version", "severity": "info", "status": "observed",
                "evidence": f"Server negotiated {cert['protocol']}.",
                "impact": "Current protocol version observed.",
            })
        if cert.get("days_remaining") is not None:
            if cert["days_remaining"] < 0:
                findings.append({
                    "check": "tls_certificate_expiry", "severity": "high", "status": "confirmed",
                    "evidence": f"Certificate expired {abs(cert['days_remaining'])} day(s) ago (notAfter {cert['not_after']}).",
                    "impact": "An expired certificate breaks trust validation for clients. Renew it.",
                })
            elif cert["days_remaining"] < 14:
                findings.append({
                    "check": "tls_certificate_expiry", "severity": "medium", "status": "confirmed",
                    "evidence": f"Certificate expires in {cert['days_remaining']} day(s) (notAfter {cert['not_after']}).",
                    "impact": "Renew before expiry to avoid a trust/availability incident.",
                })
            else:
                findings.append({
                    "check": "tls_certificate_expiry", "severity": "info", "status": "observed",
                    "evidence": f"Certificate valid for {cert['days_remaining']} more day(s).",
                    "impact": "No action needed.",
                })
    except Exception as exc:
        findings.append({
            "check": "tls_handshake", "severity": "info", "status": "inconclusive",
            "evidence": f"Could not complete a TLS handshake on port {https_port} ({type(exc).__name__}).",
            "impact": "No TLS conclusion can be drawn; the port may be closed, filtered, or non-TLS.",
        })


    try:
        status, headers, _final_url = _http_headers(f"https://{target}:{https_port}/")
        evidence["https_headers"] = headers
        missing = [h for h in SECURITY_HEADERS if h not in headers]
        for h in missing:
            findings.append({
                "check": f"header_{h.replace('-', '_')}", "severity": "low", "status": "observed",
                "evidence": f"HTTPS response (status {status}) did not include {h}.",
                "impact": SECURITY_HEADERS[h],
            })
        if not missing:
            findings.append({
                "check": "security_headers", "severity": "info", "status": "observed",
                "evidence": "All checked baseline security headers were present.",
                "impact": "No action needed for the checked header set.",
            })
    except Exception as exc:
        findings.append({
            "check": "https_headers", "severity": "info", "status": "inconclusive",
            "evidence": f"Could not complete a read-only HTTPS GET on port {https_port} ({type(exc).__name__}).",
            "impact": "No header conclusion can be drawn.",
        })


    try:
        status, headers, final_url = _http_headers(f"http://{target}:{http_port}/")
        evidence["http_status"] = status
        redirects_to_https = final_url.startswith("https://") or headers.get("location", "").startswith("https://")
        if redirects_to_https:
            findings.append({
                "check": "http_to_https_redirect", "severity": "info", "status": "confirmed",
                "evidence": f"Plain HTTP on port {http_port} redirects to HTTPS.",
                "impact": "Expected behaviour.",
            })
        else:
            findings.append({
                "check": "http_to_https_redirect", "severity": "medium", "status": "confirmed",
                "evidence": f"Plain HTTP on port {http_port} served content (status {status}) without redirecting to HTTPS.",
                "impact": "Clients that connect over HTTP are not upgraded automatically; add a redirect to HTTPS.",
            })
    except Exception:

        evidence["http_status"] = None

    return {
        "target": target,
        "scope": str(primary_scope),
        "mode": "non_destructive_validation",
        "exploit_executed": False,
        "evidence": evidence,
        "findings": findings,
        "summary": "BANET performed a read-only TLS certificate, protocol and HTTP security-header review. "
                    "No exploit payloads, credential attempts, state changes, or persistence actions were used.",
    }
