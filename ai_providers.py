"""DANET WIZ AI provider layer (OpenAI-compatible chat completions).

1.1.2 rewrite. What changed and why:

* Reasoning models (Groq gpt-oss, Gemini 3.x, GPT-6, Nemotron 3) spend part of the output
  budget on hidden reasoning. With the old small max_tokens the visible answer was empty
  (finish_reason "length") and the app reported "empty response". We now send a low
  reasoning effort, add headroom to the token budget and retry once with a bigger budget.
* Retired model IDs (gemini-2.5-flash, meta/llama-3.3-70b-instruct, gpt-4o-mini ...) are
  mapped to current ones, and the UI no longer pins the default model into ai_settings.json.
* "model not found / no longer available" errors trigger one automatic recovery using the
  provider's own /models list.
* Every provider failure is reported (the old fallback loop kept only the last error, so
  one provider's 404 hid another provider's real problem).
* HTTP/TLS is hardened for Windows and Linux (certifi + system CAs, readable network errors,
  retries on 429/5xx/timeouts, BOM-safe settings, non-JSON replies).
"""
from __future__ import annotations

import http.client
import json
import logging
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from paths import data_dir, resource_dir

log = logging.getLogger("danet.ai")

PROVIDERS = {
    "groq": {
        "label": "Groq", "base_url": "https://api.groq.com/openai/v1",
        "default_model": "openai/gpt-oss-120b", "env_key": "GROQ_API_KEY",
        "env_model": "GROQ_MODEL", "env_base": "GROQ_BASE_URL",
        "token_param": "max_completion_tokens", "reasoning": {"reasoning_effort": "low"}, "headroom": 1536,
        "fallback_models": ["openai/gpt-oss-120b", "openai/gpt-oss-20b"],
        "replaced": {
            "llama-3.3-70b-versatile": "openai/gpt-oss-120b",
            "llama-3.1-8b-instant": "openai/gpt-oss-20b",
            "qwen/qwen3-32b": "openai/gpt-oss-120b",
            "qwen/qwen3.6-27b": "openai/gpt-oss-120b",
            "meta-llama/llama-4-scout-17b-16e-instruct": "openai/gpt-oss-120b",
            "meta-llama/llama-4-maverick-17b-128e-instruct": "openai/gpt-oss-120b",
            "moonshotai/kimi-k2-instruct-0905": "openai/gpt-oss-120b",
            "moonshotai/kimi-k2-instruct": "openai/gpt-oss-120b",
        },
    },
    "nvidia": {
        "label": "NVIDIA NIM", "base_url": "https://integrate.api.nvidia.com/v1",
        "default_model": "nvidia/nemotron-3-super-120b-a12b", "env_key": "NVIDIA_API_KEY",
        "env_model": "NVIDIA_MODEL", "env_base": "NVIDIA_BASE_URL",
        "token_param": "max_tokens", "reasoning": {}, "headroom": 3072,
        "fallback_models": ["nvidia/nemotron-3-super-120b-a12b", "nvidia/nemotron-3-nano-30b-a3b",
                            "nvidia/nemotron-3-ultra-550b-a55b"],
        "replaced": {
            "meta/llama-3.3-70b-instruct": "nvidia/nemotron-3-super-120b-a12b",
            "meta/llama3-70b-instruct": "nvidia/nemotron-3-super-120b-a12b",
            "nvidia/llama-3.1-nemotron-70b-instruct": "nvidia/nemotron-3-super-120b-a12b",
        },
    },
    "openrouter": {
        "label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1",
        "default_model": "openai/gpt-6-luna", "env_key": "OPENROUTER_API_KEY",
        "env_model": "OPENROUTER_MODEL", "env_base": "OPENROUTER_BASE_URL",
        "token_param": "max_tokens", "reasoning": {"reasoning": {"effort": "low"}}, "headroom": 1536,
        "fallback_models": ["openai/gpt-6-luna", "openai/gpt-oss-120b"],
        "replaced": {"openai/gpt-4o-mini": "openai/gpt-6-luna"},
    },
    "openai": {
        "label": "OpenAI", "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-6-luna", "env_key": "OPENAI_API_KEY",
        "env_model": "OPENAI_MODEL", "env_base": "OPENAI_BASE_URL",
        "token_param": "max_completion_tokens", "reasoning": {"reasoning_effort": "low"}, "headroom": 1536,
        "fallback_models": ["gpt-6-luna"],
        "replaced": {"gpt-4o-mini": "gpt-6-luna"},
    },
    "gemini": {
        "label": "Google Gemini", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "default_model": "gemini-3.5-flash-lite", "env_key": "GEMINI_API_KEY",
        "env_model": "GEMINI_MODEL", "env_base": "GEMINI_BASE_URL",
        "token_param": "max_tokens", "reasoning": {"reasoning_effort": "low"}, "headroom": 1536,
        "fallback_models": ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-3.6-flash",
                            "gemini-4-neon", "gemini-4-carbon"],
        "replaced": {
            "gemini-2.5-flash": "gemini-3.5-flash-lite",
            "gemini-2.5-flash-preview-05-20": "gemini-3.5-flash-lite",
            "gemini-2.5-flash-preview-09-2025": "gemini-3.5-flash-lite",
            "gemini-2.5-pro": "gemini-3.8-flash",
            "gemini-2.0-flash": "gemini-3.5-flash-lite",
            "gemini-2.0-flash-001": "gemini-3.5-flash-lite",
            "gemini-2.0-flash-lite": "gemini-3.5-flash-lite",
            "gemini-2.0-flash-lite-001": "gemini-3.5-flash-lite",
            "gemini-1.5-flash": "gemini-3.5-flash-lite",
            "gemini-1.5-flash-8b": "gemini-3.5-flash-lite",
            "gemini-1.5-pro": "gemini-3.8-flash",
        },
    },
}
DEFAULT_PROVIDER = "groq"

MAX_BUDGET = 16384          # hard ceiling for the output-token budget we ever request
MIN_BUDGET = 1024           # reasoning models need room even for one-word answers
_TRANSIENT = {408, 425, 429, 500, 502, 503, 504}

_LOCK = threading.RLock()
_SETTINGS_FILE = data_dir() / "ai_settings.json"
_RESOLVED = {}              # provider -> (configured model, model that actually worked)
_LAST_ERRORS = {}           # provider -> {"error": str, "at": float}


def configure(settings_file):
    global _SETTINGS_FILE
    _SETTINGS_FILE = Path(settings_file)
    _RESOLVED.clear()
    _LAST_ERRORS.clear()


def _version():
    try:
        return (resource_dir() / "VERSION").read_text(encoding="utf-8").strip() or "1.1"
    except OSError:
        return "1.1"


# --------------------------------------------------------------------------- settings

def _load():
    try:
        # utf-8-sig: Windows editors (Notepad, PowerShell) love to add a BOM, which made
        # json.loads fail and silently dropped every saved key.
        data = json.loads(_SETTINGS_FILE.read_text(encoding="utf-8-sig"))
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


def base_url(provider):
    meta = PROVIDERS[provider]
    return (str(_stored(provider).get("base_url") or "").strip()
            or os.environ.get(meta["env_base"], "").strip() or meta["base_url"])


def _clean_model(value):
    v = str(value or "").strip()
    return v[len("models/"):] if v.startswith("models/") else v


def _is_official_endpoint(provider):
    return base_url(provider).rstrip("/") == PROVIDERS[provider]["base_url"].rstrip("/")


def _migrate(provider, model):
    """Map retired model IDs to their replacement (official endpoints only)."""
    model = _clean_model(model)
    if model and _is_official_endpoint(provider):
        return PROVIDERS[provider]["replaced"].get(model, model)
    return model


def configured_model(provider):
    """The model the user asked for (after migration), before any runtime recovery."""
    meta = PROVIDERS[provider]
    raw = (str(_stored(provider).get("model") or "").strip()
           or os.environ.get(meta["env_model"], "").strip())
    return _migrate(provider, raw) or meta["default_model"]


def model_name(provider):
    chosen = configured_model(provider)
    resolved = _RESOLVED.get(provider)
    return resolved[1] if resolved and resolved[0] == chosen else chosen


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
        err = _LAST_ERRORS.get(pid)
        out["providers"].append({
            "id": pid, "label": meta["label"], "configured": bool(key),
            "key_hint": _mask(key) if key else "", "model": model_name(pid),
            "default_model": meta["default_model"], "base_url": base_url(pid),
            "active": pid == active, "last_error": err["error"] if err else "",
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
            if base is not None:
                b = base.strip()
                if b and not b.startswith(("https://", "http://localhost", "http://127.0.0.1")):
                    raise ValueError("Base URL must use https:// (or be localhost).")
                if b:
                    entry["base_url"] = b
                else:
                    entry.pop("base_url", None)
            if model is not None:
                meta = PROVIDERS[provider]
                m = _clean_model(model)
                official = (entry.get("base_url") or os.environ.get(meta["env_base"], "").strip()
                            or meta["base_url"]).rstrip("/") == meta["base_url"].rstrip("/")
                # Never pin the default (or a retired/old default) into the settings file:
                # that is how gemini-2.5-flash stayed forever after Google retired it.
                if not m or m == meta["default_model"] or (official and m in meta["replaced"]):
                    entry.pop("model", None)
                else:
                    entry["model"] = m
            if not entry:
                data["providers"].pop(provider, None)
            _RESOLVED.pop(provider, None)
        if active is not None:
            if active not in PROVIDERS:
                raise ValueError("Unknown provider.")
            data["active"] = active
        if fallback is not None:
            data["fallback"] = bool(fallback)
        _save(data)
    return status()


# --------------------------------------------------------------------------- errors

class ProviderError(RuntimeError):
    """A provider call failed. `status` is the HTTP code (None for network-level problems)."""

    def __init__(self, status, message, retry_after=None, transient=False):
        self.status = status
        self.message = message
        self.retry_after = retry_after
        self.transient = transient or (status in _TRANSIENT)
        super().__init__(f"HTTP {status}: {message}" if status else message)


def _scrub(text):
    text = str(text)
    for pid in PROVIDERS:
        try:
            key = api_key(pid)
        except Exception:  # noqa: BLE001 - never let error handling raise
            key = ""
        if key and len(key) >= 8:
            text = text.replace(key, "••••")
    return text


def _api_message(body):
    """Pull the human message out of an API error body (dict, list-of-dicts or plain text)."""
    text = (body or "").strip()
    try:
        data = json.loads(text)
    except ValueError:
        return _scrub(text[:400]) or "empty error body"
    if isinstance(data, list) and data:
        data = data[0]
    if isinstance(data, dict):
        err = data.get("error", data)
        if isinstance(err, dict):
            msg = err.get("message") or err.get("detail") or err.get("status") or ""
            code = err.get("code")
            return _scrub(f"{msg}" + (f" (code {code})" if code and str(code) not in str(msg) else ""))[:400]
        if isinstance(err, str):
            return _scrub(err)[:400]
        if data.get("detail") or data.get("message"):
            return _scrub(str(data.get("detail") or data.get("message")))[:400]
    return _scrub(text[:400])


def _hint(exc):
    st = getattr(exc, "status", None)
    msg = str(exc).lower()
    if st in (400, 401, 403) and any(w in msg for w in ("api key", "api_key", "invalid_api_key", "unauthorized", "authentication", "permission denied")):
        return "The provider rejected the API key. Re-paste it in Settings → AI provider."
    if st == 404 or "no longer available" in msg or "model_not_found" in msg:
        return "The model name is unavailable. Clear the Model field to use the current default."
    if st == 429:
        return "Rate limit or quota reached. Wait a minute, check billing/quota, or enable the fallback provider."
    if st and st >= 500:
        return "The provider is having problems. Try again shortly or enable the fallback provider."
    if "certificate" in msg or "tls" in msg or "ssl" in msg:
        return "TLS verification failed. Check the system clock, antivirus HTTPS scanning and any corporate proxy."
    if st is None and ("timed out" in msg or "unreachable" in msg or "connect" in msg or "resolve" in msg):
        return "Could not reach the provider. Check internet access, firewall and proxy settings."
    return ""


def _remember_error(provider, exc):
    _LAST_ERRORS[provider] = {"error": _scrub(str(exc))[:500], "at": time.time()}


def last_error(provider=None):
    """Most recent provider error text (for showing the real reason in the UI)."""
    if provider:
        return (_LAST_ERRORS.get(provider) or {}).get("error", "")
    if not _LAST_ERRORS:
        return ""
    return max(_LAST_ERRORS.values(), key=lambda e: e["at"])["error"]


# --------------------------------------------------------------------------- HTTP / TLS

_SSL_CTX = None
_SSL_LOCK = threading.Lock()
_CA_BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
               "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")


def _ssl_context():
    """System trust store (Windows cert store / distro CAs) plus certifi, so frozen builds work anywhere."""
    global _SSL_CTX
    with _SSL_LOCK:
        if _SSL_CTX is None:
            ctx = ssl.create_default_context()
            for env in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
                path = os.environ.get(env, "").strip()
                if path and os.path.isfile(path):
                    try:
                        ctx.load_verify_locations(cafile=path)
                    except (ssl.SSLError, OSError):
                        pass
            try:
                import certifi
                ctx.load_verify_locations(cafile=certifi.where())
            except Exception:  # noqa: BLE001 - certifi is optional
                for path in _CA_BUNDLES:
                    if os.path.isfile(path):
                        try:
                            ctx.load_verify_locations(cafile=path)
                            break
                        except (ssl.SSLError, OSError):
                            continue
            _SSL_CTX = ctx
        return _SSL_CTX


def _timeout():
    try:
        return max(5.0, float(os.environ.get("DANET_AI_TIMEOUT", "60")))
    except ValueError:
        return 60.0


def _opener(url):
    host = (urlparse(url).hostname or "").lower()
    handlers = [urllib.request.HTTPSHandler(context=_ssl_context())]
    if host in ("localhost", "127.0.0.1", "::1"):
        handlers.append(urllib.request.ProxyHandler({}))      # never send loopback through a proxy
    return urllib.request.build_opener(*handlers)


def _request_json(method, url, key, payload=None, timeout=None, extra_headers=None):
    """One HTTP round trip with retries on 429/5xx/timeouts. Returns the parsed JSON."""
    timeout = timeout or _timeout()
    headers = {"Accept": "application/json", "Authorization": f"Bearer {key}",
               "User-Agent": f"DANET-WIZ/{_version()}", **(extra_headers or {})}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    opener = _opener(url)
    attempts = 3
    for n in range(attempts):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with opener.open(req, timeout=timeout) as r:
                raw = r.read()
            try:
                return json.loads(raw.decode("utf-8-sig"))
            except ValueError:
                snippet = re.sub(r"\s+", " ", raw.decode("utf-8", "replace"))[:160]
                raise ProviderError(None, f"The provider returned a non-JSON reply (is the base URL correct?): {snippet}") from None
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            retry_after = None
            try:
                retry_after = float(exc.headers.get("Retry-After")) if exc.headers.get("Retry-After") else None
            except (TypeError, ValueError):
                pass
            err = ProviderError(exc.code, _api_message(body), retry_after=retry_after)
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, ssl.SSLCertVerificationError):
                err = ProviderError(None, f"TLS certificate verification failed: {reason}")
            elif isinstance(reason, ssl.SSLError):
                err = ProviderError(None, f"TLS error talking to the provider: {reason}", transient=True)
            elif isinstance(reason, socket.gaierror):
                err = ProviderError(None, f"Could not resolve the provider host (DNS/internet problem): {reason}", transient=True)
            elif isinstance(reason, (socket.timeout, TimeoutError)):
                err = ProviderError(None, f"Timed out after {timeout:.0f}s waiting for the provider.", transient=True)
            else:
                err = ProviderError(None, f"Could not connect to the provider: {reason}", transient=True)
        except (socket.timeout, TimeoutError):
            err = ProviderError(None, f"Timed out after {timeout:.0f}s waiting for the provider.", transient=True)
        except ssl.SSLError as exc:
            err = ProviderError(None, f"TLS error talking to the provider: {exc}", transient=True)
        except (ConnectionError, OSError, http.client.HTTPException) as exc:
            err = ProviderError(None, f"Network error talking to the provider: {exc}", transient=True)
        if err.transient and n < attempts - 1 and not (err.status is None and "Timed out" in err.message and n >= 1):
            delay = err.retry_after if err.retry_after is not None else 1.5 * (2 ** n)
            if delay <= 8:
                log.warning("AI request failed (%s); retrying in %.1fs", err, delay)
                time.sleep(delay)
                continue
        raise err
    raise ProviderError(None, "AI request failed")  # pragma: no cover


class _Obj:
    def __init__(self, data):
        self._d = data

    def __getattr__(self, name):
        v = self._d.get(name) if isinstance(self._d, dict) else None
        if isinstance(v, list):
            return [_Obj(i) if isinstance(i, dict) else i for i in v]
        return _Obj(v) if isinstance(v, dict) else v


class _Completions:
    def __init__(self, base, key, timeout, extra_headers=None):
        self._base, self._key, self._timeout = base.rstrip("/"), key, timeout
        self._headers = extra_headers or {}

    def raw(self, **payload):
        return _request_json("POST", self._base + "/chat/completions", self._key, payload,
                             timeout=self._timeout, extra_headers=self._headers)

    def create(self, **payload):
        return _Obj(self.raw(**payload))


class _Client:
    def __init__(self, base_url, api_key, timeout=None, extra_headers=None):
        from types import SimpleNamespace
        self._base, self._key, self._timeout = base_url.rstrip("/"), api_key, timeout
        self._headers = extra_headers or {}
        self.chat = SimpleNamespace()
        self.chat.completions = _Completions(base_url, api_key, timeout, extra_headers)

    def list_models(self):
        data = _request_json("GET", self._base + "/models", self._key, timeout=min(self._timeout or 30, 30),
                             extra_headers=self._headers)
        items = data.get("data") if isinstance(data, dict) else data
        if isinstance(items, dict):
            items = items.get("models")
        ids = []
        for item in items or []:
            mid = item.get("id") or item.get("name") if isinstance(item, dict) else item
            if mid:
                ids.append(_clean_model(mid))
        return ids


def client(provider=None):
    provider = provider or active_provider()
    key = api_key(provider)
    if not key:
        raise RuntimeError(f"No API key configured for {PROVIDERS[provider]['label']}. "
                           "Add one in Settings → AI provider.")
    headers = {"X-Title": "DANET WIZ"} if provider == "openrouter" else {}
    return _Client(base_url(provider), key, timeout=_timeout(), extra_headers=headers)


# --------------------------------------------------------------------------- chat logic

_THINK_RE = re.compile(r"<think(?:ing)?>.*?</think(?:ing)?>", re.S | re.I)
_MODEL_GONE = ("no longer available", "not found", "does not exist", "decommission", "deprecated",
               "unknown model", "model_not_found", "not supported for", "has been shut down", "retired")


def _extract(data):
    """Return (visible_text, finish_reason) from a chat-completions reply, tolerating odd shapes."""
    if not isinstance(data, dict):
        raise ProviderError(None, f"Unexpected reply from the provider: {str(data)[:160]}")
    if data.get("error") and not data.get("choices"):
        err = data["error"]
        msg = err.get("message") if isinstance(err, dict) else str(err)
        code = err.get("code") if isinstance(err, dict) else None
        status = code if isinstance(code, int) else None
        raise ProviderError(status, _scrub(msg or "provider returned an error")[:400])
    choices = data.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        raise ProviderError(None, "The provider reply contained no choices.")
    choice = choices[0]
    message = choice.get("message") or {}
    content = message.get("content")
    if isinstance(content, list):          # some gateways return content parts
        content = "".join(p.get("text", "") if isinstance(p, dict) else str(p) for p in content)
    text = _THINK_RE.sub("", str(content or ""))
    if "<think>" in text.lower():          # unterminated think block = budget ran out mid-thought
        text = text[: text.lower().index("<think>")]
    return text.strip(), choice.get("finish_reason"), message


def _negotiate(exc, opts, budget):
    """Adapt optional request parameters to what this model accepts. Returns new budget or None if nothing to change."""
    msg = str(exc).lower()
    if opts["temperature"] is not None and "temperature" in msg:
        opts["temperature"] = None
        return budget
    if opts["reasoning"] and "reasoning" in msg:
        opts["reasoning"] = {}
        return budget
    tp = opts["token_param"]
    other = "max_tokens" if tp == "max_completion_tokens" else "max_completion_tokens"
    if "max_tokens" in msg or "max_completion_tokens" in msg:
        if any(p in msg for p in ("too large", "exceed", "maximum", "at most", "less than or equal", "greater than the")):
            nums = [int(n) for n in re.findall(r"\b(\d{3,6})\b", msg)]
            smaller = [n for n in nums if n < budget]
            return max(256, max(smaller) if smaller else budget // 2)
        if other in msg or "unsupported" in msg or "not supported" in msg or "unrecognized" in msg or "unknown" in msg:
            opts["token_param"] = other
            return budget
    return None


def _model_missing(exc):
    if not isinstance(exc, ProviderError) or exc.status not in (400, 403, 404):
        return False
    msg = str(exc).lower()
    return "model" in msg and (exc.status == 404 or any(p in msg for p in _MODEL_GONE))


def _recover_model(provider, failed, cli):
    """Pick a working replacement for a model the provider says is gone, using the provider's own list."""
    meta = PROVIDERS[provider]
    candidates = [m for m in dict.fromkeys([meta["default_model"], *meta["fallback_models"]]) if m != failed]
    try:
        available = set(cli.list_models())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not list %s models: %s", provider, exc)
        available = None
    for cand in candidates:
        if available is None or cand in available:
            return cand
    return None


def _create(provider, model, messages, temperature, max_tokens):
    """Run one chat completion with parameter negotiation. Returns (text, finish_reason, model_used)."""
    meta = PROVIDERS[provider]
    cli = client(provider)
    opts = {"temperature": temperature, "reasoning": dict(meta.get("reasoning") or {}),
            "token_param": meta.get("token_param", "max_tokens")}
    budget = min(max(int(max_tokens) + int(meta.get("headroom", 1024)), MIN_BUDGET), MAX_BUDGET)
    grown, recovered, requested = 0, False, model
    for _ in range(10):
        payload = {"model": model, "messages": messages, opts["token_param"]: budget}
        if opts["temperature"] is not None:
            payload["temperature"] = opts["temperature"]
        payload.update(opts["reasoning"])
        try:
            data = cli.chat.completions.raw(**payload)
        except ProviderError as exc:
            if exc.status in (400, 422):
                new_budget = _negotiate(exc, opts, budget)
                if new_budget is not None:
                    budget = new_budget
                    continue
            if not recovered and _model_missing(exc):
                recovered = True
                alt = _recover_model(provider, model, cli)
                if alt:
                    log.warning("%s model %r is unavailable; switching to %r", meta["label"], model, alt)
                    model = alt
                    continue
            raise
        text, finish, _message = _extract(data)
        if text:
            if model != requested:
                _RESOLVED[provider] = (requested, model)
            return text, finish, model
        if finish == "length" and grown < 2 and budget < MAX_BUDGET:
            # the whole budget went on hidden reasoning: give it more room and try again
            grown += 1
            budget = min(budget * 3, MAX_BUDGET)
            log.warning("%s returned no visible text (finish_reason=length); retrying with budget %d", meta["label"], budget)
            continue
        if finish == "length":
            raise ProviderError(None, f"{meta['label']} used its whole token budget on internal reasoning and returned "
                                      f"no answer (model {model}). Pick a non-reasoning model or lower its reasoning effort.")
        raise ProviderError(None, f"{meta['label']} returned an empty answer (model {model}, finish_reason {finish or 'none'}).")
    raise ProviderError(None, f"{meta['label']} did not accept the request after several adjustments.")


def complete(messages, temperature=0.2, max_tokens=700, provider=None):
    """Return (text, provider_id). Raises with ALL provider failures listed, not just the last one."""
    if isinstance(messages, str):
        messages = [{"role": "user", "content": messages}]
    first = provider or active_provider()
    order = [first]
    if provider is None and fallback_enabled():
        order += [p for p in PROVIDERS if p != first and api_key(p)]
    failures = []
    for pid in order:
        try:
            text, _finish, _model = _create(pid, model_name(pid), messages, temperature, max_tokens)
            if text:
                _LAST_ERRORS.pop(pid, None)
                return text, pid
            failures.append((pid, RuntimeError("empty response")))
        except Exception as exc:  # noqa: BLE001
            _remember_error(pid, exc)
            log.warning("AI provider %s failed: %s", pid, _scrub(str(exc)))
            failures.append((pid, exc))
    if len(failures) == 1:
        raise failures[0][1]
    raise ProviderError(None, " | ".join(f"{PROVIDERS[p]['label']}: {_scrub(str(e))[:240]}" for p, e in failures))


def test(provider):
    if provider not in PROVIDERS:
        return {"ok": False, "error": "Unknown provider."}
    if not api_key(provider):
        return {"ok": False, "error": "No API key configured."}
    started = time.time()
    try:
        text, _finish, used = _create(provider, model_name(provider), [{"role": "user", "content": "Reply with the single word: ready"}], 0, 20)
        _LAST_ERRORS.pop(provider, None)
        out = {"ok": True, "model": used, "reply": text[:60], "ms": int((time.time() - started) * 1000)}
        wanted = configured_model(provider)
        if used != wanted:
            out["note"] = f"{wanted} is unavailable, so DANET switched to {used}."
        return out
    except Exception as exc:  # noqa: BLE001
        _remember_error(provider, exc)
        hint = _hint(exc)
        return {"ok": False, "error": f"{type(exc).__name__}: {_scrub(str(exc))[:300]}" + (f" — {hint}" if hint else "")}
