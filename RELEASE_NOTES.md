## DANET WIZ 1.1.2 — AI provider fixes (Windows + Linux)

**Fixes the AI features returning empty responses and Gemini's `HTTP 404 … model is no longer available`.**

- **Gemini:** default model is now `gemini-3.5-flash-lite` (Google retired `gemini-2.5-flash`). Old saved settings are repaired automatically; DANET also recovers by itself if a provider says "model not found".
- **Empty responses:** reasoning models (Groq gpt-oss, Gemini 3.x, GPT-6, Nemotron 3) were running out of output tokens before answering. DANET now sets low reasoning effort, adds token headroom and retries with a bigger budget.
- **Honest errors:** every provider's real failure is shown (with a hint), not just the last one; keys are never included.
- **Stale defaults updated:** NVIDIA → `nvidia/nemotron-3-super-120b-a12b`, OpenAI / OpenRouter → `gpt-6-luna`.
- **Windows/Linux hardening:** BOM-safe `.env`/settings, readable network/TLS errors, retries on 429/5xx, bundled CA certificates in the executables.
- CI now smoke-tests TLS and version on both executables.

**Upgrade:** replace the executable (or the source folder). Your `data/` folder, keys and scan history are kept. If you ever shared a zip or repo containing `data/ai_settings.json`, rotate those keys.
