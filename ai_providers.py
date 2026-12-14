from __future__ import annotations
import json, os, threading
from pathlib import Path
import urllib.error
import urllib.request

PROVIDERS = {
    "groq": {
        "label": "Groq", "base_url": "https://api.groq.com/openai/v1",
        "default_model": "openai/gpt-oss-120b", "env_key": "GROQ_API_KEY",
        "env_model": "GROQ_MODEL", "env_base": "GROQ_BASE_URL",
    },
    "nvidia": {
        "label": "NVIDIA NIM", "base_url": "https://integrate.api.nvidia.com/v1",
        "default_model": "meta/llama-3.3-70b-instruct", "env_key": "NVIDIA_API_KEY",
        "env_model": "NVIDIA_MODEL", "env_base": "NVIDIA_BASE_URL",
    },
    "openrouter": {
        "label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1",
        "default_model": "openai/gpt-4o-mini", "env_key": "OPENROUTER_API_KEY",
        "env_model": "OPENROUTER_MODEL", "env_base": "OPENROUTER_BASE_URL",
    },
    "openai": {
        "label": "OpenAI", "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini", "env_key": "OPENAI_API_KEY",
        "env_model": "OPENAI_MODEL", "env_base": "OPENAI_BASE_URL",
    },
    "gemini": {
        "label": "Google Gemini", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "default_model": "gemini-2.5-flash", "env_key": "GEMINI_API_KEY",
        "env_model": "GEMINI_MODEL", "env_base": "GEMINI_BASE_URL",
    },
}
DEFAULT_PROVIDER = "groq"

_LOCK = threading.RLock()
from paths import data_dir
_SETTINGS_FILE = data_dir() / "ai_settings.json"


def configure(settings_file):
    global _SETTINGS_FILE
    _SETTINGS_FILE = Path(settings_file)


def _load():
    try:
        data = json.loads(_SETTINGS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(data):
    _SETTINGS_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = _SETTINGS_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    tmp.replace(_SETTINGS_FILE)


def _stored(provider):
    return (_load().get("providers") or {}).get(provider) or {}


def api_key(provider):
    meta = PROVIDERS[provider]
    return (str(_stored(provider).get("api_key") or "").strip()
            or os.environ.get(meta["env_key"], "").strip())


def model_name(provider):
    meta = PROVIDERS[provider]
    return (str(_stored(provider).get("model") or "").strip()
            or os.environ.get(meta["env_model"], "").strip() or meta["default_model"])


def base_url(provider):
    meta = PROVIDERS[provider]
    return (str(_stored(provider).get("base_url") or "").strip()
            or os.environ.get(meta["env_base"], "").strip() or meta["base_url"])


def active_provider():
    chosen = str(_load().get("active") or "").strip()
    if chosen in PROVIDERS:
        return chosen

    for pid in PROVIDERS:
        if api_key(pid):
            return pid
    return DEFAULT_PROVIDER


def active_model():
    return model_name(active_provider())


def fallback_enabled():
    return bool(_load().get("fallback", False))


def _mask(key):
    return ("•" * 8 + key[-4:]) if len(key) > 8 else ("•" * len(key))


def status():
    active = active_provider()
    out = {"active": active, "fallback": fallback_enabled(), "providers": []}
    for pid, meta in PROVIDERS.items():
        key = api_key(pid)
        out["providers"].append({
            "id": pid, "label": meta["label"], "configured": bool(key),
            "key_hint": _mask(key) if key else "", "model": model_name(pid),
            "default_model": meta["default_model"], "base_url": base_url(pid),
            "active": pid == active,
        })
    return out


def update(provider=None, api_key_value=None, model=None, base=None, active=None, fallback=None, clear_key=False):
    with _LOCK:
        data = _load()
        data.setdefault("providers", {})
        if provider is not None:
            if provider not in PROVIDERS:
                raise ValueError("Unknown provider.")
            entry = data["providers"].setdefault(provider, {})
            if clear_key:
                entry.pop("api_key", None)
            elif api_key_value and api_key_value.strip():
                entry["api_key"] = api_key_value.strip()
            if model is not None:
                if model.strip():
                    entry["model"] = model.strip()
                else:
                    entry.pop("model", None)
            if base is not None:
                b = base.strip()
                if b and not b.startswith(("https://", "http://localhost", "http://127.0.0.1")):
                    raise ValueError("Base URL must use https:// (or be localhost).")
                if b:
                    entry["base_url"] = b
                else:
                    entry.pop("base_url", None)
        if active is not None:
            if active not in PROVIDERS:
                raise ValueError("Unknown provider.")
            data["active"] = active
        if fallback is not None:
            data["fallback"] = bool(fallback)
        _save(data)
    return status()


class _Obj:
    def __init__(self, data):
        self._d = data

    def __getattr__(self, name):
        v = self._d.get(name) if isinstance(self._d, dict) else None
        if isinstance(v, list):
            return [_Obj(i) if isinstance(i, dict) else i for i in v]
        return _Obj(v) if isinstance(v, dict) else v


class _Completions:
    def __init__(self, base, key, timeout):
        self._base, self._key, self._timeout = base.rstrip("/"), key, timeout

    def create(self, **payload):
        req = urllib.request.Request(
            self._base + "/chat/completions", data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self._key}",
                     "User-Agent": "DANET-WIZ/1.1"})
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as r:
                return _Obj(json.loads(r.read().decode("utf-8")))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400]
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from None


class _Client:
    def __init__(self, base_url, api_key, timeout=30.0):
        from types import SimpleNamespace
        self.chat = SimpleNamespace()
        self.chat.completions = _Completions(base_url, api_key, timeout)


def client(provider=None):
    provider = provider or active_provider()
    key = api_key(provider)
    if not key:
        raise RuntimeError(f"No API key configured for {PROVIDERS[provider]['label']}. "
                           "Add one in Settings → AI provider.")
    return _Client(base_url(provider), key)


def _create(cli, model, messages, temperature, max_tokens):
    try:
        return cli.chat.completions.create(model=model, messages=messages,
                                           temperature=temperature, max_tokens=max_tokens)
    except Exception as exc:
        text = str(exc)
        if "max_completion_tokens" in text or "temperature" in text:
            return cli.chat.completions.create(model=model, messages=messages,
                                               max_completion_tokens=max_tokens)
        raise


def complete(messages, temperature=0.2, max_tokens=700, provider=None):
    if isinstance(messages, str):
        messages = [{"role": "user", "content": messages}]
    first = provider or active_provider()
    order = [first]
    if provider is None and fallback_enabled():
        order += [p for p in PROVIDERS if p != first and api_key(p)]
    last_error = None
    for pid in order:
        try:
            resp = _create(client(pid), model_name(pid), messages, temperature, max_tokens)
            text = (resp.choices[0].message.content or "").strip()
            if text:
                return text, pid
            last_error = RuntimeError("empty response")
        except Exception as exc:
            last_error = exc
    raise last_error or RuntimeError("AI request failed")


def test(provider):
    if provider not in PROVIDERS:
        return {"ok": False, "error": "Unknown provider."}
    if not api_key(provider):
        return {"ok": False, "error": "No API key configured."}
    try:
        text, _ = complete("Reply with the single word: ready", temperature=0, max_tokens=20, provider=provider)
        return {"ok": True, "model": model_name(provider), "reply": text[:60]}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}
