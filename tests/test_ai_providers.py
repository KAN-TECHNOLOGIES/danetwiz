import json
import pytest
import ai_providers as ap


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    ap.configure(tmp_path / "ai_settings.json")
    for meta in ap.PROVIDERS.values():
        monkeypatch.delenv(meta["env_key"], raising=False)
        monkeypatch.delenv(meta["env_model"], raising=False)


def test_five_providers_available():
    assert set(ap.PROVIDERS) == {"groq", "nvidia", "openrouter", "openai", "gemini"}


def test_status_never_contains_secret(tmp_path):
    ap.update(provider="openai", api_key_value="sk-super-secret-1234")
    blob = json.dumps(ap.status())
    assert "sk-super-secret" not in blob and "1234" in blob


def test_select_active_provider_and_model():
    ap.update(provider="gemini", api_key_value="g-key-9999", model="gemini-2.5-pro")
    ap.update(active="gemini")
    assert ap.active_provider() == "gemini" and ap.active_model() == "gemini-2.5-pro"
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

    def fake_create(cli, model, messages, temperature, max_tokens):
        calls.append(model)
        if len(calls) == 1:
            raise RuntimeError("groq down")
        class R:
            choices = [type("C", (), {"message": type("M", (), {"content": "hello"})()})()]
        return R()

    monkeypatch.setattr(ap, "_create", fake_create)
    text, used = ap.complete("hi")
    assert text == "hello" and used == "openai" and len(calls) == 2


def test_no_fallback_when_disabled(monkeypatch):
    ap.update(provider="groq", api_key_value="k1-aaaaaaaa")
    ap.update(provider="openai", api_key_value="k2-bbbbbbbb")
    ap.update(active="groq", fallback=False)
    monkeypatch.setattr(ap, "_create", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        ap.complete("hi")
