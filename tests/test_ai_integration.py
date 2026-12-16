"""End-to-end: Flask routes -> ai_providers -> a fake OpenAI-compatible server that behaves like
a reasoning model (hidden reasoning eats the token budget) and like Google's retired-model 404."""
import importlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

LOCAL = {"REMOTE_ADDR": "127.0.0.1"}


class ReasoningServer:
    """Answers only when the output budget leaves room after ~800 hidden reasoning tokens."""

    def __init__(self, answer, gone_model=None):
        self.calls = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, obj):
                raw = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self._send(200, {"data": [{"id": "models/gemini-3.5-flash-lite"}]})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.calls.append(body)
                if gone_model and body["model"] == gone_model:
                    return self._send(404, [{"error": {"code": 404, "message": f"This model models/{gone_model} is no longer available to new users."}}])
                budget = body.get("max_tokens") or body.get("max_completion_tokens") or 0
                if budget < 800:
                    return self._send(200, {"choices": [{"message": {"content": "", "reasoning": "hmm"}, "finish_reason": "length"}]})
                self._send(200, {"choices": [{"message": {"content": answer(body)}, "finish_reason": "stop"}]})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DANET_HOME", str(tmp_path))
    # danet_modules.* import ai_providers at import time, so purge them too or they keep a stale copy
    for name in [m for m in sys.modules if m in ("app", "ai_providers", "diagnoser") or m == "danet_modules" or m.startswith("danet_modules.")]:
        del sys.modules[name]
    app_mod = importlib.import_module("app")
    ap = importlib.import_module("ai_providers")
    monkeypatch.setattr(ap.time, "sleep", lambda *_a, **_k: None)
    c = app_mod.app.test_client()
    c.post("/activate", data={"activation_key": "DA-NET"}, environ_base=LOCAL)
    servers = []

    def use(provider, server, model=None):
        servers.append(server)
        r = c.post("/api/ai/settings", json={"provider": provider, "api_key": "test-key-123456",
                                             "base_url": server.url, **({"model": model} if model else {})}, environ_base=LOCAL)
        assert r.status_code == 200, r.get_json()
        c.post("/api/ai/settings", json={"active": provider}, environ_base=LOCAL)

    yield c, ap, use
    for s in servers:
        s.close()


def test_test_button_works_with_a_reasoning_model(env):
    c, ap, use = env
    use("groq", ReasoningServer(lambda b: "ready"))
    r = c.post("/api/ai/test", json={"provider": "groq"}, environ_base=LOCAL)
    assert r.status_code == 200 and r.get_json()["ok"] and r.get_json()["reply"] == "ready"


def test_chat_gets_an_answer_instead_of_the_unreachable_message(env):
    c, ap, use = env
    plan = json.dumps({"action": "answer", "reply": "Your network looks fine.", "tool": None, "arguments": {}})
    use("groq", ReasoningServer(lambda b: plan))
    r = c.post("/chat", json={"q": "is my network healthy?"}, environ_base=LOCAL)
    assert r.status_code == 200 and r.get_json()["reply"] == "Your network looks fine."


def test_analyst_endpoint_answers(env):
    c, ap, use = env
    use("groq", ReasoningServer(lambda b: "No findings. [Discovery]"))
    r = c.post("/api/m/analyst/ask", json={"q": "any problems?"}, environ_base=LOCAL)
    assert r.status_code == 200 and r.get_json()["answer"].startswith("No findings")


def test_ui_does_not_pin_the_default_model_and_old_pin_is_healed(env):
    c, ap, use = env
    # What the 1.1.1 settings screen did on every Save/Test/Use: send the current model back.
    c.post("/api/ai/settings", json={"provider": "gemini", "api_key": "g-key-123456", "model": "gemini-2.5-flash"}, environ_base=LOCAL)
    gem = {p["id"]: p for p in c.get("/api/ai/settings", environ_base=LOCAL).get_json()["providers"]}["gemini"]
    assert gem["model"] == "gemini-3.5-flash-lite"
    assert "gemini-2.5-flash" not in ap._SETTINGS_FILE.read_text()


def test_gone_model_recovers_through_the_settings_route(env):
    c, ap, use = env
    srv = ReasoningServer(lambda b: "x", gone_model="gemini-9-flash")
    use("gemini", srv, model="gemini-9-flash")
    c.post("/api/ai/settings", json={"provider": "gemini", "model": "gemini-9-flash"}, environ_base=LOCAL)
    # the server's /models list offers the current default, so the app recovers by itself
    r = c.post("/api/ai/test", json={"provider": "gemini"}, environ_base=LOCAL)
    assert r.get_json()["ok"] and r.get_json()["model"] == "gemini-3.5-flash-lite"


def test_health_reports_version(env):
    c, ap, use = env
    assert c.get("/health", environ_base=LOCAL).get_json()["version"] == open("VERSION").read().strip()
