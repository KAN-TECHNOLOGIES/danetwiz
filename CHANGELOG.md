# Changelog

## 1.1.2 — 2026-12-16

AI providers were failing on both Windows and Linux: Gemini answered HTTP 404 ("models/gemini-2.5-flash is no longer
available to new users") and the other providers returned empty responses.

### Fixed
- **Gemini 404.** Google retired `gemini-2.5-flash` (shutdown 1 Dec 2026). The default is now `gemini-3.5-flash-lite`.
  The old model had also been written into `data/ai_settings.json` by the settings screen, so changing the default
  alone would not have helped; retired IDs are now migrated automatically.
- **Empty responses.** Reasoning models (Groq `openai/gpt-oss-120b`, Gemini 3.x, GPT-6, Nemotron 3) spend part of
  `max_tokens` on hidden reasoning, so the small budgets used by the Test button (20), diagnosis (300) and chat (500)
  left no room for the answer (`finish_reason: length`, `content: ""`). DANET now requests low reasoning effort,
  adds headroom to the budget, and retries with a larger budget before giving up.
- **Misleading errors.** The fallback loop kept only the last provider's error, so one provider's 404 hid another
  provider's real failure, and chat/diagnosis swallowed errors entirely. All provider errors are now reported, with a
  hint (bad key, quota, network, TLS), and API keys are scrubbed from messages.
- **Other stale defaults.** NVIDIA `meta/llama-3.3-70b-instruct` (endpoint deprecated) is replaced by
  `nvidia/nemotron-3-super-120b-a12b`; OpenAI and OpenRouter `gpt-4o-mini` (shutdown announced for 14 Jan 2027) are
  replaced by `gpt-6-luna`.
- **Windows.** `.env` and `ai_settings.json` saved with a UTF-8 BOM (Notepad, PowerShell) were silently ignored.
  Only `HTTPError` was handled, so timeouts, DNS, TLS and dropped connections surfaced as raw tracebacks.
- **Linux/Windows executables.** HTTPS now uses the system trust store plus a bundled `certifi` CA list, so the
  PyInstaller builds verify TLS on any distribution and behind inspecting proxies that are in the Windows store.
- Version strings were inconsistent (1.0.0 / 1.1.0 / 1.1.1). Everything now reads the `VERSION` file.

### Added
- Automatic recovery from "model not found": DANET lists the provider's models, switches to a current one and reports
  it on the Test button.
- Parameter negotiation: unsupported `temperature`, `max_tokens` / `max_completion_tokens` or reasoning parameters are
  dropped or swapped automatically.
- Retries with back-off on HTTP 429/5xx and timeouts; `DANET_AI_TIMEOUT` setting.
- `danet --selftest-tls`, run by CI against both executables; CI also checks the reported version and that no
  provider default is a retired model.
- 25 new tests, including a fake reasoning-model server that reproduces the failures end to end.

### Security
- The packaged source no longer contains `data/ai_settings.json`, the SQLite database or the activation file.
  Rotate any API key that was ever stored in a zip or repository copy.

## 1.1.1 and earlier

See the GitHub Releases page.
