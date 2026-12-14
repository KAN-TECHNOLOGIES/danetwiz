import importlib
import os
import sys
import tempfile

import pytest

LOCAL = {"REMOTE_ADDR": "127.0.0.1"}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DANET_HOME", str(tmp_path))
    for name in [m for m in sys.modules if m in ("app", "ai_providers", "diagnoser")]:
        del sys.modules[name]
    app_mod = importlib.import_module("app")
    c = app_mod.app.test_client()
    c.post("/activate", data={"activation_key": "DA-NET"}, environ_base=LOCAL)
    return c


def test_non_json_bodies_do_not_return_415(client):
    for path in ("/cancel", "/api/events/1", "/api/investigations"):
        assert client.post(path, data="x", environ_base=LOCAL).status_code != 415


def test_bad_numbers_return_400_not_500(client):
    assert client.get("/sniff?count=abc", environ_base=LOCAL).status_code == 400
    r = client.post("/api/tls-audit", json={"target": "127.0.0.1", "https_port": "abc"}, environ_base=LOCAL)
    assert r.status_code == 400


def test_out_of_scope_boltscan_is_403(client):
    assert client.get("/boltscan?ip=8.8.8.8", environ_base=LOCAL).status_code == 403


def test_ipv4_mapped_loopback_is_allowed(client):
    assert client.get("/health", environ_base={"REMOTE_ADDR": "::ffff:127.0.0.1"}).status_code == 200


def test_pdf_report_survives_markup_in_text(client):
    import app as A
    scan = {"lan": {"subnet": "10.0.0.0/24", "devices": []}}
    sec = {"finding_count": 0, "severity_counts": {}, "findings": [], "limitations": ["a <b & c"]}
    A.save_scan(scan, {"status": "x"}, sec)
    r = client.get("/api/report.pdf", environ_base=LOCAL)
    assert r.status_code == 200 and r.data.startswith(b"%PDF")


def test_openssh_banner_uses_product_field():
    from security_assessment import assess_device
    dev = {"ip": "10.0.0.5", "ports": [{"port": 22, "proto": "tcp", "service": "ssh",
                                         "product": "OpenSSH", "version": "6.6.1"}]}
    assert any("OpenSSH" in f["title"] for f in assess_device(dev, []))


def test_tshark_rows_match_filtered_fields(monkeypatch):
    import scanner
    monkeypatch.setattr(scanner, "run", lambda *a, **k: "1.1.1.1,2.2.2.2")
    out = scanner.tshark_fields(iface="eth0", fields=["ip.src", "bad field!", "ip.dst"])
    assert out["rows"][0] == {"ip.src": "1.1.1.1", "ip.dst": "2.2.2.2"}


def test_diagnoser_prompt_has_real_newlines(monkeypatch):
    import diagnoser
    seen = {}
    monkeypatch.setattr(diagnoser.ai_providers, "complete",
                        lambda prompt, **k: (seen.setdefault("p", prompt), "ok")[1:] and ("ok", "groq"))
    diagnoser.explain({}, "fine")
    assert "\\n" not in seen["p"]
