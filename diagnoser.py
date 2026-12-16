import json
import logging
import os
import ai_providers

log = logging.getLogger("danet.diagnoser")


GROQ_MODEL = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b").strip() or "openai/gpt-oss-120b"


def _client():
    return ai_providers.client()


def rule_diagnose(data):
    gw = data.get("gateway", {})
    inet = data.get("internet", {})
    dns = data.get("dns", {})
    lan = data.get("lan", {})

    gw_ms = gw.get("ping_ms")
    gw_loss = gw.get("loss_pct") or 0
    inet_ms = inet.get("ping_ms")
    inet_loss = inet.get("loss_pct") or 0
    sys_dns = dns.get("system_ms")
    cf_dns = dns.get("cloudflare_ms")
    devices = lan.get("devices_online") or 0

    if gw_ms is None:
        return "gateway", "Gateway did not respond to ping, local network or router is down."
    if gw_loss > 0 or gw_ms > 50:
        return "gateway", f"Gateway latency {gw_ms} ms with {gw_loss}% loss, local WiFi or router issue."
    if inet_ms is None or inet_loss > 0 or inet_ms > 100:
        return "isp", f"Gateway is fine but internet latency {inet_ms} ms with {inet_loss}% loss, ISP or upstream issue."
    if sys_dns and cf_dns and sys_dns > max(cf_dns * 3, 100):
        return "dns", f"System DNS takes {sys_dns} ms while Cloudflare takes {cf_dns} ms, local DNS resolver is the bottleneck."
    if devices > 15 and gw_ms > 20:
        return "overload", f"{devices} devices online and gateway latency {gw_ms} ms, router may be overloaded."
    return "healthy", "All metrics are within normal range."


def explain(data, conclusion):

    lan = data.get("lan", {})
    safe_summary = {
        "gateway_ping_ms": data.get("gateway", {}).get("ping_ms"),
        "gateway_loss_pct": data.get("gateway", {}).get("loss_pct"),
        "internet_ping_ms": data.get("internet", {}).get("ping_ms"),
        "internet_loss_pct": data.get("internet", {}).get("loss_pct"),
        "system_dns_ms": data.get("dns", {}).get("system_ms"),
        "cloudflare_dns_ms": data.get("dns", {}).get("cloudflare_ms"),
        "devices_online": lan.get("devices_online"),
        "device_count": len(lan.get("devices") or []),
    }
    prompt = (
        f"Operational metrics: {json.dumps(safe_summary)}\n"
        f"Confirmed conclusion: {conclusion}\n"
        "Rewrite the conclusion as one short sentence a non-technical person can understand. "
        "Only output that sentence. Do not infer vulnerabilities or invent findings."
    )
    try:
        text, _ = ai_providers.complete(prompt, temperature=0.1, max_tokens=300)
        return text if text else conclusion
    except Exception as exc:
        log.warning("AI phrasing unavailable, using the rule-engine sentence: %s", exc)
        return conclusion


def diagnose(data, log=None):
    log = log or (lambda _m: None)
    log("running rule engine")
    key, conclusion = rule_diagnose(data)
    log(f"rule result: {key}")
    log("asking DANET WIZ to phrase the result")
    sentence = explain(data, conclusion)
    log("done")
    return {"key": key, "conclusion": conclusion, "sentence": sentence}
