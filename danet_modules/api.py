from __future__ import annotations
import json, os, threading, time
from functools import wraps
from flask import Blueprint, jsonify, request, Response
import ai_providers
import danet_modules as core
from . import threat, traffic, pulse, infra, diagnostics, forensics, discovery, device_intel, analyst

bp = Blueprint("danet_modules", __name__)


def _operator_clients():
    return {x.strip() for x in os.environ.get("DANET_COMMAND_CLIENTS", "127.0.0.1,::1").split(",") if x.strip()}


def operator_only(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if request.remote_addr not in _operator_clients():
            return jsonify({"ok": False, "error": "This action is limited to the DANET operator machine (see DANET_COMMAND_CLIENTS in .env)."}), 403
        return fn(*a, **kw)
    return wrapper


def _body():
    return request.get_json(silent=True) or {}


def _err(exc, code=400):
    return jsonify({"ok": False, "error": str(exc)}), code


@bp.get("/api/ai/settings")
def ai_settings():
    return jsonify({"ok": True, **ai_providers.status()})


@bp.post("/api/ai/settings")
@operator_only
def ai_settings_update():
    b = _body()
    try:
        st = ai_providers.update(provider=b.get("provider"), api_key_value=b.get("api_key"), model=b.get("model"),
                                 base=b.get("base_url"), active=b.get("active"), fallback=b.get("fallback"),
                                 clear_key=bool(b.get("clear_key")))
        return jsonify({"ok": True, **st})
    except ValueError as exc:
        return _err(exc)


@bp.post("/api/ai/test")
@operator_only
def ai_test():
    res = ai_providers.test(_body().get("provider") or ai_providers.active_provider())
    return jsonify(res), (200 if res.get("ok") else 502)


@bp.get("/api/m/tools")
def tools():
    return jsonify({"ok": True, "tools": core.tool_status(), "pulse_running": pulse.running()})


@bp.get("/api/m/discovery")
def discovery_view():
    return jsonify({"ok": True, "history": discovery.scan_history(15), "stale": discovery.never_seen_again(14)})


@bp.get("/api/m/traffic")
def traffic_view():
    return jsonify({"ok": True, "interfaces": traffic.interfaces(), "captures": traffic.recent_captures(10), "ntopng": traffic.ntopng_status()})


@bp.post("/api/m/traffic/capture")
@operator_only
def traffic_capture():
    b = _body()
    try:
        res = traffic.capture(iface=b.get("iface"), seconds=int(b.get("seconds") or 15), bpf=str(b.get("bpf") or ""),
                              engine=str(b.get("engine") or "tshark"), investigation_id=b.get("investigation_id"))
    except (ValueError, TypeError) as exc:
        return _err(exc)
    return jsonify(res), (200 if res.get("ok") else 422)


@bp.get("/api/m/threats")
def threats_view():
    return jsonify({"ok": True, "status": threat.status(), "alerts": threat.recent_alerts(100), "zeek": threat.zeek_protocol_summary(),
                    "captures": traffic.recent_captures(10)})


@bp.post("/api/m/threats/ingest")
def threats_ingest():
    return jsonify({"ok": True, "suricata": threat.ingest_suricata(), "zeek": threat.ingest_zeek()})


@bp.post("/api/m/threats/analyse-capture")
def threats_analyse_capture():
    b = _body()
    with core.connect() as db:
        row = db.execute("SELECT id,pcap_path FROM traffic_captures WHERE id=?", (b.get("capture_id"),)).fetchone()
    if not row:
        return _err("Unknown capture.", 404)
    tool = b.get("tool")
    if tool == "suricata":
        res = threat.suricata_on_pcap(row["pcap_path"])
    elif tool == "zeek":
        res = threat.zeek_on_pcap(row["pcap_path"], f"capture-{row['id']}")
    else:
        return _err("Choose suricata or zeek.")
    return jsonify(res), (200 if res.get("ok") else 422)


@bp.get("/api/m/pulse")
def pulse_view():
    return jsonify({"ok": True, "running": pulse.running(), "targets": pulse.list_targets()})


@bp.post("/api/m/pulse/targets")
def pulse_add():
    b = _body()
    try:
        tid = pulse.add_target(b.get("name"), b.get("host"), b.get("method", "icmp"), b.get("port"), b.get("interval_s", 30), b.get("device_key"))
    except (ValueError, TypeError) as exc:
        return _err(exc)
    if not pulse.running():
        pulse.start()
    return jsonify({"ok": True, "id": tid})


@bp.delete("/api/m/pulse/targets/<int:tid>")
def pulse_delete(tid):
    pulse.delete_target(tid)
    return jsonify({"ok": True})


@bp.post("/api/m/pulse/targets/<int:tid>/toggle")
def pulse_toggle(tid):
    pulse.set_enabled(tid, bool(_body().get("enabled")))
    return jsonify({"ok": True})


@bp.post("/api/m/pulse/start")
def pulse_start():
    pulse.start()
    return jsonify({"ok": True, "running": pulse.running()})


@bp.post("/api/m/pulse/stop")
def pulse_stop():
    pulse.stop()
    return jsonify({"ok": True, "running": False})


@bp.get("/api/m/infra")
def infra_view():
    return jsonify({"ok": True, "targets": infra.list_targets()})


@bp.post("/api/m/infra/targets")
@operator_only
def infra_add():
    b = _body()
    try:
        tid = infra.add_target(b.get("name"), b.get("host"), b.get("version", "2c"), b.get("community", ""), b.get("port", 161), b.get("v3"))
    except (ValueError, TypeError) as exc:
        return _err(exc)
    return jsonify({"ok": True, "id": tid})


@bp.delete("/api/m/infra/targets/<int:tid>")
@operator_only
def infra_delete(tid):
    infra.delete_target(tid)
    return jsonify({"ok": True})


@bp.post("/api/m/infra/targets/<int:tid>/poll")
def infra_poll(tid):
    res = infra.poll(tid)
    return jsonify(res), (200 if res.get("ok") else 502)


@bp.get("/api/m/diagnostics")
def diag_view():
    return jsonify({"ok": True, "runs": diagnostics.recent_runs(10)})


@bp.post("/api/m/diagnostics/mtr")
def diag_mtr():
    b = _body()
    try:
        res = diagnostics.run_mtr(b.get("target"), int(b.get("cycles") or 10))
    except (ValueError, TypeError) as exc:
        return _err(exc)
    return jsonify(res), (200 if res.get("ok") else 422)


@bp.get("/api/m/forensics")
def forensics_view():
    inv = request.args.get("investigation_id", type=int)
    return jsonify({"ok": True, "evidence": forensics.list_evidence(inv),
                    "timeline": forensics.timeline(ip=request.args.get("ip") or None, investigation_id=inv),
                    "captures": traffic.recent_captures(10)})


@bp.post("/api/m/forensics/evidence")
def forensics_add():
    b = _body()
    ref = b.get("ref_path")
    if b.get("capture_id") is not None:
        with core.connect() as db:
            row = db.execute("SELECT pcap_path FROM traffic_captures WHERE id=?", (b["capture_id"],)).fetchone()
        if not row:
            return _err("Unknown capture.", 404)
        ref = row["pcap_path"]
    elif ref:
        return _err("Attach files by capture_id; arbitrary paths are not accepted from the browser.")
    try:
        eid = forensics.add_evidence(b.get("kind") or ("pcap" if ref else "note"), b.get("title"), ref, b.get("investigation_id"), b.get("meta"))
    except ValueError as exc:
        return _err(exc)
    return jsonify({"ok": True, "id": eid})


@bp.get("/api/m/forensics/evidence/<int:eid>/verify")
def forensics_verify(eid):
    return jsonify(forensics.verify(eid))


@bp.get("/api/m/forensics/bundle/<int:ident>.json")
def forensics_bundle(ident):
    bundle = forensics.case_bundle(ident)
    if not bundle:
        return _err("Unknown investigation.", 404)
    return Response(json.dumps(bundle, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=danet-case-{ident}.json"})


@bp.get("/api/m/device/<path:device_key>")
def device_view(device_key):
    story = device_intel.device_story(device_key)
    return (jsonify({"ok": True, **story}) if story else _err("Unknown device.", 404))


_ANALYST_HISTORY = {}


@bp.post("/api/m/analyst/ask")
def analyst_ask():
    q = str(_body().get("q") or "")
    hist = _ANALYST_HISTORY.setdefault(request.remote_addr, [])
    try:
        res = analyst.ask(q, hist)
    except ValueError as exc:
        return _err(exc)
    except Exception as exc:
        return jsonify({"ok": False, "error": f"AI request failed: {ai_providers.last_error() or type(exc).__name__}. Check Settings → AI provider."}), 503
    hist += [{"role": "user", "content": q}, {"role": "assistant", "content": res["answer"]}]
    del hist[:-12]
    return jsonify({"ok": True, **res})


@bp.post("/api/m/analyst/summary/<int:ident>")
def analyst_summary(ident):
    try:
        return jsonify({"ok": True, **analyst.investigation_summary(ident, save=bool(_body().get("save")))})
    except ValueError as exc:
        return _err(exc, 404)
    except Exception as exc:
        return jsonify({"ok": False, "error": f"AI request failed: {ai_providers.last_error() or type(exc).__name__}."}), 503


def _ingest_loop():
    while True:
        try:
            if os.path.exists(threat.suricata_eve_path()):
                threat.ingest_suricata()
            if threat.zeek_log_dir():
                threat.ingest_zeek()
        except Exception:
            pass
        time.sleep(15)


def register(app, db_path, data_dir, background=True):
    core.init(db_path, data_dir)
    app.register_blueprint(bp)
    if background:
        pulse.autostart()
        threading.Thread(target=_ingest_loop, name="danet-ingest", daemon=True).start()
