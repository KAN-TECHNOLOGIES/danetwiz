import json, sqlite3
import pytest
import danet_modules as core
from danet_modules import traffic, threat, pulse, infra, diagnostics, forensics, discovery, device_intel
from intelligence import init_intelligence_db, record_scan


@pytest.fixture()
def env(tmp_path):
    db = tmp_path / "t.sqlite3"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, data_json TEXT NOT NULL, diagnosis_json TEXT NOT NULL DEFAULT '{}', security_json TEXT NOT NULL DEFAULT '{}')")
    init_intelligence_db(db)
    core.init(db, tmp_path)
    return tmp_path


def scan(devs):
    return {"lan": {"subnet": "192.168.1.0/24", "devices_online": len(devs), "devices": devs}, "gateway": {"ip": "192.168.1.1"}}


def test_summarise_rows_counts_protocols_pairs_and_scan_pattern():
    rows = [f"192.168.1.5\t192.168.1.9\t\t\t100\teth:ethertype:ip:tcp:tls\t{p}\t" for p in range(1, 121)]
    rows += ["192.168.1.7\t8.8.8.8\t\t\t80\teth:ethertype:ip:udp:dns\t\t53"]
    s = traffic.summarise_rows(rows, 10)
    assert s["packets"] == 121 and s["bytes"] == 12080
    assert s["protocols"][0]["protocol"] == "tls"
    assert s["pairs"][0]["src"] == "192.168.1.5" and s["pairs"][0]["distinct_ports"] == 120
    assert any("scan-like" in o for o in s["observations"])
    assert s["packets_per_sec"] == 12.1


def test_tcpdump_fallback_parser():
    lines = ["12:00:01.1 IP 192.168.1.5.51234 > 93.184.216.34.443: tcp 517", "garbage"]
    rows = traffic.parse_tcpdump_lines(lines)
    s = traffic.summarise_rows(rows, 5)
    assert s["packets"] == 1 and s["pairs"][0]["dst"] == "93.184.216.34"


def test_capture_rejects_bad_interface_and_filter(env):
    assert not traffic.capture(iface="eth0;rm -rf /")["ok"]
    assert not traffic.capture(iface="lo", bpf="tcp; reboot")["ok"]


EVE = json.dumps({"timestamp": "2026-12-14T10:00:00+0000", "event_type": "alert", "src_ip": "192.168.1.20", "dest_ip": "10.0.0.5",
                  "proto": "TCP", "alert": {"signature": "ET SCAN Nmap", "category": "Attempted Recon", "severity": 1, "signature_id": 2000}})


def test_parse_eve_alert_maps_severity():
    a = threat.parse_eve_alert(EVE)
    assert a["severity"] == "high" and a["signature"] == "ET SCAN Nmap"
    assert threat.parse_eve_alert('{"event_type":"dns"}') is None
    assert threat.parse_eve_alert("not json") is None


def test_ingest_suricata_incremental_and_correlates_device(env, tmp_path):
    record_scan(core.DB_PATH, scan([{"ip": "192.168.1.20", "mac": "aa:bb:cc:dd:ee:01", "hostname": "cam", "vendor": "Acme", "ports": []}]), {})
    eve = tmp_path / "eve.json"
    eve.write_text(EVE + "\n")
    r1 = threat.ingest_suricata(str(eve))
    r2 = threat.ingest_suricata(str(eve))
    assert r1["new_alerts"] == 1 and r2["new_alerts"] == 0
    with eve.open("a") as f:
        f.write(EVE + "\n")
    assert threat.ingest_suricata(str(eve))["new_alerts"] == 1
    alerts = threat.recent_alerts()
    assert alerts[0]["device_key"] == "aa:bb:cc:dd:ee:01"
    with core.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM network_events WHERE event_type='suricata_alert'").fetchone()[0] == 2


def test_suricata_missing_log_is_reported(env):
    assert "not found" in threat.ingest_suricata("/nonexistent/eve.json")["error"]


def test_parse_zeek_tsv_and_json():
    tsv = "#separator \\x09\n#fields\tts\tnote\tmsg\tsrc\n#types\ttime\tstring\tstring\taddr\n1700000000.0\tScan::Port_Scan\tscanner\t192.168.1.9\n"
    rows = threat.parse_zeek_log(tsv)
    assert rows == [{"ts": "1700000000.0", "note": "Scan::Port_Scan", "msg": "scanner", "src": "192.168.1.9"}]
    assert threat.parse_zeek_log('{"ts":1.5,"note":"X"}')[0]["note"] == "X"


def test_ingest_zeek_notices_once(env, tmp_path):
    d = tmp_path / "zeek"; d.mkdir()
    (d / "notice.log").write_text('{"ts":1700000000.5,"note":"Scan::Port_Scan","msg":"scan","src":"192.168.1.9"}\n')
    (d / "conn.log").write_text("")
    assert threat.ingest_zeek(str(d))["new_alerts"] == 1
    assert threat.ingest_zeek(str(d))["new_alerts"] == 0


def make_target(env, host="192.168.1.1"):
    tid = pulse.add_target("gw", host, "icmp")
    with core.connect() as db:
        return dict(db.execute("SELECT * FROM pulse_targets WHERE id=?", (tid,)).fetchone())


def test_pulse_rejects_public_and_hostnames(env):
    with pytest.raises(ValueError):
        pulse.add_target("x", "8.8.8.8")
    with pytest.raises(ValueError):
        pulse.add_target("x", "example.com")
    with pytest.raises(ValueError):
        pulse.add_target("x", "192.168.1.5", "tcp")


def test_pulse_down_after_three_failures_then_recovery(env):
    t = make_target(env)
    assert pulse.record_result(t, True, 1.0) == []
    assert pulse.record_result(t, False, None) == [] and pulse.record_result(t, False, None) == []
    assert pulse.record_result(t, False, None) == ["pulse_down"]
    assert pulse.record_result(t, False, None) == []
    assert pulse.record_result(t, True, 2.0) == ["pulse_recovered"]
    row = pulse.list_targets()[0]
    assert row["status"] == "up" and row["uptime_24h"] is not None


def test_pulse_flapping_raises_unstable_once(env):
    t = make_target(env)
    raised = []
    for up in [True, False] * 6:
        raised += pulse.record_result(t, up, 1.0 if up else None)
    assert raised.count("pulse_unstable") == 1


def test_tcp_check_detects_open_and_closed_port():
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
    port = s.getsockname()[1]
    assert pulse.check_tcp("127.0.0.1", port)[0] is True
    s.close()
    assert pulse.check_tcp("127.0.0.1", port, 0.5)[0] is False


def test_snmp_parsing_and_counter_wrap():
    out = '.1.3.6.1.2.1.2.2.1.2.1 "eth0"\n.1.3.6.1.2.1.2.2.1.2.2 "eth1"\n'
    assert infra.table(infra.parse_pairs(out), infra.OID["ifDescr"]) == {"1": "eth0", "2": "eth1"}
    assert infra.compute_rate(1000, 2000, 10, False) == 800
    assert infra.compute_rate(2 ** 32 - 500, 500, 10, False) == 800
    assert infra.compute_rate(None, 5, 10, True) is None


def test_snmp_target_validation(env):
    with pytest.raises(ValueError):
        infra.add_target("r", "8.8.8.8", "2c", "public")
    with pytest.raises(ValueError):
        infra.add_target("r", "192.168.1.1", "2c", "has space")
    with pytest.raises(ValueError):
        infra.add_target("r", "192.168.1.1", "3", v3={"user": "u", "level": "authPriv", "auth_proto": "SHA", "auth_pass": "short"})
    tid = infra.add_target("r", "192.168.1.1", "2c", "public")
    assert "community" not in infra.list_targets()[0] and tid


def test_snmp_v3_args_built_without_shell(env):
    tid = infra.add_target("r", "192.168.1.1", "3", v3={"user": "mon", "level": "authPriv", "auth_proto": "SHA", "auth_pass": "authpass123", "priv_proto": "AES", "priv_pass": "privpass123"})
    with core.connect() as db:
        t = dict(db.execute("SELECT * FROM snmp_targets WHERE id=?", (tid,)).fetchone())
    args = infra._auth_args(t)
    assert args[args.index("-u") + 1] == "mon" and "-X" in args


MTR_JSON = json.dumps({"report": {"hubs": [
    {"count": 1, "host": "192.168.1.1", "Loss%": 0, "Snt": 10, "Last": 1, "Avg": 1, "Best": 1, "Wrst": 2, "StDev": 0.1},
    {"count": 2, "host": "10.1.1.1", "Loss%": 40, "Snt": 10, "Last": 9, "Avg": 9, "Best": 8, "Wrst": 12, "StDev": 1},
    {"count": 3, "host": "8.8.8.8", "Loss%": 0, "Snt": 10, "Last": 12, "Avg": 12, "Best": 11, "Wrst": 15, "StDev": 1}]}})


def test_mtr_distinguishes_rate_limit_from_real_loss():
    hops = diagnostics.parse_json_report(MTR_JSON)
    findings = " ".join(diagnostics.analyse(hops))
    assert "rate-limiting" in findings
    hops[2]["loss_pct"] = 40
    assert "likely source" in " ".join(diagnostics.analyse(hops))


def test_mtr_text_parser_and_target_validation():
    txt = "HOST: kali  Loss%   Snt   Last   Avg  Best  Wrst StDev\n  1.|-- 192.168.1.1   0.0%    5    1.0   1.2   0.9   2.0   0.3\n"
    assert diagnostics.parse_text_report(txt)[0]["host"] == "192.168.1.1"
    for bad in ("-oProxy", "a b", "x;y", ""):
        with pytest.raises(ValueError):
            diagnostics.valid_target(bad)
    assert diagnostics.valid_target("example.com") == "example.com"


def test_evidence_hash_verify_and_path_restriction(env, tmp_path):
    from intelligence import create_investigation
    inv = create_investigation(core.DB_PATH, "case", "192.168.1.20", "s")
    f = tmp_path / "captures" / "a.pcap"; f.write_bytes(b"x" * 100)
    eid = forensics.add_evidence("pcap", "cap", str(f), inv)
    assert forensics.verify(eid)["intact"] is True
    f.write_bytes(b"tampered")
    assert forensics.verify(eid)["intact"] is False
    with pytest.raises(ValueError):
        forensics.add_evidence("log", "passwd", "/etc/passwd")
    with pytest.raises(ValueError):
        forensics.add_evidence("note", "n", None, 9999)


def test_timeline_merges_sources_and_bundle(env):
    from intelligence import create_investigation, update_investigation
    inv = create_investigation(core.DB_PATH, "case", "192.168.1.20", "s")
    update_investigation(core.DB_PATH, inv, action="isolated port")
    core.add_event("high", "pulse_down", "Device unreachable", "gw down", ip="192.168.1.20")
    forensics.add_evidence("note", "observed beaconing", None, inv)
    kinds = {t["source"] for t in forensics.timeline(investigation_id=inv)}
    assert {"event", "case", "evidence"} <= kinds
    b = forensics.case_bundle(inv)
    assert b["investigation"]["actions"][0]["action"] == "isolated port" and b["evidence"]


def test_discovery_new_and_missing_devices(env):
    a = {"ip": "192.168.1.2", "mac": "aa:aa:aa:aa:aa:01", "ports": []}
    b = {"ip": "192.168.1.3", "mac": "aa:aa:aa:aa:aa:02", "ports": [{"port": 22}]}
    with core.connect() as db:
        db.execute("INSERT INTO scans(data_json) VALUES(?)", (json.dumps(scan([a])),))
        db.execute("INSERT INTO scans(data_json) VALUES(?)", (json.dumps(scan([b])),))
    latest = discovery.scan_history()[0]
    assert latest["new_devices"][0]["ip"] == "192.168.1.3" and latest["missing_devices"] == ["aa:aa:aa:aa:aa:01"]


def test_device_story_combines_history_availability_and_traffic(env):
    d1 = {"ip": "192.168.1.20", "mac": "aa:bb:cc:dd:ee:01", "ports": [{"port": 80, "proto": "tcp", "service": "http"}]}
    d2 = dict(d1, ip="192.168.1.21")
    record_scan(core.DB_PATH, scan([d1]), {}); record_scan(core.DB_PATH, scan([d2]), {})
    with core.connect() as db:
        db.execute("INSERT INTO traffic_captures(created_at,iface) VALUES('t','eth0')")
        db.execute("INSERT INTO traffic_flows(capture_id,ts,src,dst,packets,bytes) VALUES(1,'t','192.168.1.21','8.8.8.8',5,500)")
    story = device_intel.device_story("aa:bb:cc:dd:ee:01")
    assert [h["ip"] for h in story["identity_history"]] == ["192.168.1.20", "192.168.1.21"]
    assert story["services_seen"][0]["port"] == "80/tcp"
    assert story["communication"][0]["peer"] == "8.8.8.8"
    assert story["availability"]["monitored"] is False
