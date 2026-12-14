import ipaddress
import pytest
from tls_audit import audit_target


def test_audit_refuses_out_of_scope_target():
    scope = ipaddress.ip_network("192.168.10.0/24")
    with pytest.raises(ValueError):
        audit_target("192.168.11.5", scope)


def test_audit_result_declares_non_destructive_mode(monkeypatch):
    scope = ipaddress.ip_network("192.168.10.0/24")

    def fake_cert_report(target, port, timeout=4.0):
        return {
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "subject_cn": target,
            "subject_alt_names": [target],
            "not_after": "Jan  1 00:00:00 2099 GMT",
            "days_remaining": 9000,
            "der_length": 900,
        }

    def fake_http_headers(url, timeout=4.0):
        if url.startswith("https"):
            return 200, {
                "strict-transport-security": "max-age=63072000",
                "content-security-policy": "default-src 'self'",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "no-referrer",
            }, url
        raise OSError("no plaintext listener")

    monkeypatch.setattr("tls_audit._certificate_report", fake_cert_report)
    monkeypatch.setattr("tls_audit._http_headers", fake_http_headers)

    result = audit_target("192.168.10.5", scope)
    assert result["exploit_executed"] is False
    assert result["mode"] == "non_destructive_validation"
    checks = {f["check"] for f in result["findings"]}
    assert "tls_protocol_version" in checks
    assert "tls_certificate_expiry" in checks


def test_audit_flags_outdated_protocol_and_missing_headers(monkeypatch):
    scope = ipaddress.ip_network("192.168.10.0/24")

    def fake_cert_report(target, port, timeout=4.0):
        return {
            "protocol": "TLSv1.1",
            "cipher": "ECDHE-RSA-AES128-SHA",
            "subject_cn": target,
            "subject_alt_names": [],
            "not_after": "Jan  1 00:00:00 2020 GMT",
            "days_remaining": -400,
            "der_length": 700,
        }

    def fake_http_headers(url, timeout=4.0):
        if url.startswith("https"):
            return 200, {}, url
        raise OSError("no plaintext listener")

    monkeypatch.setattr("tls_audit._certificate_report", fake_cert_report)
    monkeypatch.setattr("tls_audit._http_headers", fake_http_headers)

    result = audit_target("192.168.10.5", scope)
    severities = {f["check"]: f["severity"] for f in result["findings"]}
    assert severities["tls_protocol_version"] == "high"
    assert severities["tls_certificate_expiry"] == "high"
    assert any(k.startswith("header_") for k in severities)
