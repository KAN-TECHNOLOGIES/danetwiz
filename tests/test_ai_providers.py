import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import ai_providers as ap


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    ap.configure(tmp_path / "ai_settings.json")
    for meta in ap.PROVIDERS.values():
        monkeypatch.delenv(meta["env_key"], raising=False)
        monkeypatch.delenv(meta["env_model"], raising=False)
        monkeypatch.delenv(meta["env_base"], raising=False)
    monkeypatch.setattr(ap.time, "sleep", lambda *_a, **_k: None)   # keep retry tests instant


# ----------------------------------------------------------------------------- fake provider

class Fake:
    """Tiny OpenAI-compatible server whose behaviour each test scripts via `Fake.handler`."""

    def __init__(self, handler):
        self.requests = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, status, body, ctype="application/json", headers=None):
                raw = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                outer.requests.append(("GET", self.path, None))
                res = handler("GET", self.path, None)
                self._reply(*res)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                outer.requests.append(("POST", self.path, body))
                res = handler("POST", self.path, body)
                self._reply(*res)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def chat(content, finish="stop", **extra):
    msg = {"role": "assistant", "content": content, **extra}
    return {"choices": [{"index": 0, "message": msg, "finish_reason": finish}]}


@pytest.fixture
def fake():
    made = []

    def make(handler, provider="groq", model=None):
        f = Fake(handler)
        made.append(f)
        ap.update(provider=provider, api_key_value="test-key-123456", base=f.url, model=model)
        ap.update(active=provider)
        return f

    yield make
    for f in made:
        f.close()


# ----------------------------------------------------------------------------- settings (existing behaviour)

def test_five_providers_available():
    assert set(ap.PROVIDERS) == {"groq", "nvidia", "openrouter", "openai", "gemini"}


def test_status_never_contains_secret(tmp_path):
    ap.update(provider="openai", api_key_value="sk-super-secret-1234")
    blob = json.dumps(ap.status())
    assert "sk-super-secret" not in blob and "1234" in blob


def test_select_active_provider_and_model():
    ap.update(provider="gemini", api_key_value="g-key-9999", model="gemini-3.8-flash")
    ap.update(active="gemini")
    assert ap.active_provider() == "gemini" and ap.active_model() == "gemini-3.8-flash"
    assert ap.base_url("gemini").startswith("https://generativelanguage.googleapis.com")


def test_blank_key_keeps_existing_and_clear_removes():
    ap.update(provider="groq", api_key_value="gsk_abcdef123456")
    ap.update(provider="groq", api_key_value="", model="x/y")
    assert ap.api_key("groq") == "gsk_abcdef123456"
    ap.update(provider="groq", clear_key=True)
    assert ap.api_key("groq") == ""


def test_env_key_is_fallback(monkeypatch):
    monkeypatch.setenv("NVIDIA_API_KEY", "nv-env-key-0001")
    assert ap.api_key("nvidia") == "nv-env-key-0001"
    assert ap.active_provider() == "nvidia"


def test_rejects_unknown_provider_and_insecure_base_url():
    with pytest.raises(ValueError):
        ap.update(active="skynet")
    with pytest.raises(ValueError):
        ap.update(provider="openai", base="http://evil.example.com/v1")


def test_missing_key_raises_helpful_error():
    with pytest.raises(RuntimeError, match="Settings"):
        ap.client("openai")


def test_fallback_uses_next_configured_provider(monkeypatch):
    ap.update(provider="groq", api_key_value="k1-aaaaaaaa")
    ap.update(provider="openai", api_key_value="k2-bbbbbbbb")
    ap.update(active="groq", fallback=True)
    calls = []

    def fake_create(provider, model, messages, temperature, max_tokens):
        calls.append(provider)
        if len(calls) == 1:
            raise RuntimeError("groq down")
        return "hello", "stop", model

    monkeypatch.setattr(ap, "_create", fake_create)
    text, used = ap.complete("hi")
    assert text == "hello" and used == "openai" and calls == ["groq", "openai"]


def test_no_fallback_when_disabled(monkeypatch):
    ap.update(provider="groq", api_key_value="k1-aaaaaaaa")
    ap.update(provider="openai", api_key_value="k2-bbbbbbbb")
    ap.update(active="groq", fallback=False)
    monkeypatch.setattr(ap, "_create", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        ap.complete("hi")


def test_all_provider_failures_are_reported_not_just_the_last(monkeypatch):
    ap.update(provider="groq", api_key_value="k1-aaaaaaaa")
    ap.update(provider="gemini", api_key_value="k2-bbbbbbbb")
    ap.update(active="groq", fallback=True)

    def boom(provider, *a, **k):
        raise RuntimeError("groq empty" if provider == "groq" else "HTTP 404: model gone")

    monkeypatch.setattr(ap, "_create", boom)
    with pytest.raises(RuntimeError) as err:
        ap.complete("hi")
    assert "Groq: groq empty" in str(err.value) and "Google Gemini: HTTP 404" in str(err.value)


# ----------------------------------------------------------------------------- retired / pinned models (the 404)

def test_defaults_are_current_models():
    d = {k: v["default_model"] for k, v in ap.PROVIDERS.items()}
    assert d["gemini"] == "gemini-3.5-flash-lite"
    assert d["openai"] == "gpt-6-luna" and d["openrouter"] == "openai/gpt-6-luna"
    assert d["nvidia"].startswith("nvidia/nemotron-3") and d["groq"] == "openai/gpt-oss-120b"


def test_retired_gemini_model_in_old_settings_file_is_migrated(tmp_path):
    # exactly what the 1.1.1 UI wrote into data/ai_settings.json
    (tmp_path / "ai_settings.json").write_text(json.dumps({
        "providers": {"gemini": {"api_key": "g-key-123456", "model": "gemini-2.5-flash"},
                      "openai": {"model": "gpt-4o-mini"}}, "fallback": True}), encoding="utf-8")
    assert ap.model_name("gemini") == "gemini-3.5-flash-lite"
    assert ap.model_name("openai") == "gpt-6-luna"
    by_id = {x["id"]: x for x in ap.status()["providers"]}
    assert by_id["gemini"]["model"] == "gemini-3.5-flash-lite" and by_id["openai"]["model"] == "gpt-6-luna"


def test_retired_model_from_env_is_migrated(monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    assert ap.model_name("gemini") == "gemini-3.5-flash-lite"


def test_models_prefix_is_stripped():
    ap.update(provider="gemini", api_key_value="g-key-123456", model="models/gemini-3.8-flash")
    assert ap.model_name("gemini") == "gemini-3.8-flash"


def test_saving_the_default_does_not_pin_it():
    ap.update(provider="gemini", api_key_value="g-key-123456", model=ap.PROVIDERS["gemini"]["default_model"])
    ap.update(provider="gemini", model="gemini-2.5-flash")            # retired value typed by hand
    stored = json.loads(ap._SETTINGS_FILE.read_text())["providers"]["gemini"]
    assert "model" not in stored


def test_custom_endpoint_model_is_never_rewritten(fake):
    fake(lambda m, p, b: (200, chat("ok")), provider="nvidia", model="meta/llama-3.3-70b-instruct")
    assert ap.model_name("nvidia") == "meta/llama-3.3-70b-instruct"     # self-hosted NIM keeps its model


def test_settings_file_with_bom_is_still_read(tmp_path):
    (tmp_path / "ai_settings.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(
        {"providers": {"groq": {"api_key": "gsk_bom_key_1234"}}}).encode())
    assert ap.api_key("groq") == "gsk_bom_key_1234"


# ----------------------------------------------------------------------------- real HTTP behaviour

def test_reasoning_model_empty_answer_is_retried_with_bigger_budget(fake):
    """gpt-oss on Groq: hidden reasoning ate the token budget -> content '' + finish_reason 'length'."""
    def handler(method, path, body):
        budget = body.get("max_completion_tokens") or body.get("max_tokens")
        if budget < 3000:
            return 200, chat("", finish="length", reasoning="thinking...")
        return 200, chat("ready")
    f = fake(handler)
    text, used = ap.complete("Reply ready", max_tokens=300)
    assert (text, used) == ("ready", "groq")
    sent = [r[2] for r in f.requests if r[0] == "POST"]
    assert len(sent) >= 2 and sent[0]["reasoning_effort"] == "low"
    assert sent[0]["max_completion_tokens"] > 300                       # headroom was added up front
    assert "max_tokens" not in sent[0]


def test_reasoning_model_that_never_answers_gives_clear_error(fake):
    fake(lambda m, p, b: (200, chat("", finish="length")))
    with pytest.raises(ap.ProviderError, match="internal reasoning"):
        ap.complete("hi")


def test_gemini_404_model_gone_recovers_via_models_list(fake):
    """The exact 404 from the bug report: the pinned model is gone, the provider lists what exists."""
    gone = ('[{ "error": { "code": 404, "message": "This model models/gemini-2.5-flash is no longer available '
            'to new users. Please update your code to use models/gemini-3.5-flash-lite", "status": "NOT_FOUND" } }]')

    def handler(method, path, body):
        if method == "GET" and path.endswith("/models"):
            return 200, {"data": [{"id": "models/gemini-3.5-flash-lite"}, {"id": "models/gemini-3.8-flash"}]}
        if body["model"] == "gemini-3.5-flash-lite":
            return 200, chat("hello from lite")
        return 404, gone
    f = fake(handler, provider="gemini", model="gemini-3.6-flash")      # a model that now 404s
    text, used = ap.complete("hi")
    assert (text, used) == ("hello from lite", "gemini")
    assert ap.model_name("gemini") == "gemini-3.5-flash-lite"           # remembered for the session
    assert ap.test("gemini")["ok"] is True


def test_test_button_reports_model_switch(fake):
    def handler(method, path, body):
        if method == "GET":
            return 200, {"data": [{"id": "models/gemini-3.5-flash-lite"}]}
        if body["model"] != "gemini-3.5-flash-lite":
            return 404, {"error": {"code": 404, "message": "model not found"}}
        return 200, chat("ready")
    fake(handler, provider="gemini", model="gemini-3.9-flash")
    res = ap.test("gemini")
    assert res["ok"] and res["model"] == "gemini-3.5-flash-lite" and "unavailable" in res["note"]


def test_unsupported_parameters_are_dropped_automatically(fake):
    """OpenAI-style reasoning models reject temperature / max_tokens / reasoning_effort."""
    def handler(method, path, body):
        if "temperature" in body:
            return 400, {"error": {"message": "Unsupported value: 'temperature' does not support 0.2 with this model."}}
        if "max_tokens" in body:
            return 400, {"error": {"message": "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead."}}
        if "reasoning_effort" in body:
            return 400, {"error": {"message": "Unrecognized request argument supplied: reasoning_effort"}}
        return 200, chat("fine")
    fake(handler, provider="gemini")            # gemini starts on max_tokens + reasoning_effort
    assert ap.complete("hi", temperature=0.2)[0] == "fine"


def test_rate_limit_is_retried_then_succeeds(fake):
    state = {"n": 0}

    def handler(method, path, body):
        state["n"] += 1
        return (429, {"error": {"message": "rate limited"}}, "application/json", {"Retry-After": "1"}) if state["n"] == 1 else (200, chat("ok"))
    fake(handler)
    assert ap.complete("hi")[0] == "ok" and state["n"] == 2


def test_auth_error_is_reported_with_hint_and_without_the_key(fake):
    fake(lambda m, p, b: (401, {"error": {"message": "Invalid API Key test-key-123456"}}))
    res = ap.test("groq")
    assert res["ok"] is False and "test-key-123456" not in res["error"] and "API key" in res["error"]


def test_non_json_reply_gives_readable_error(fake):
    fake(lambda m, p, b: (200, "<html>Not here</html>", "text/html"))
    with pytest.raises(ap.ProviderError, match="non-JSON"):
        ap.complete("hi")


def test_content_parts_and_think_tags_are_cleaned(fake):
    fake(lambda m, p, b: (200, chat([{"type": "text", "text": "<think>plan</think>The answer."}])), provider="nvidia")
    assert ap.complete("hi")[0] == "The answer."


def test_gemini_list_shaped_error_body_is_parsed(fake):
    fake(lambda m, p, b: (400, '[{"error": {"code": 400, "message": "API key not valid. Please pass a valid API key."}}]'), provider="gemini")
    res = ap.test("gemini")
    assert "API key not valid" in res["error"]


def test_connection_failure_is_a_readable_error():
    ap.update(provider="groq", api_key_value="test-key-123456", base="http://127.0.0.1:9/v1")
    res = ap.test("groq")
    assert res["ok"] is False and "connect" in res["error"].lower()
