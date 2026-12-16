#!/usr/bin/env python3
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

exe = sys.argv[1]
port = int(sys.argv[2]) if len(sys.argv) > 2 else 5099
home = tempfile.mkdtemp()
env = {**os.environ, "DANET_HOME": home}
proc = subprocess.Popen([exe, "--no-browser", "--port", str(port)], env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
base = f"http://127.0.0.1:{port}"
expected_version = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION"), encoding="utf-8").read().strip()

try:
    tls = subprocess.run([exe, "--selftest-tls"], env=env, capture_output=True, text=True, timeout=60)
    assert tls.returncode == 0, "TLS self-test failed (no CA certificates in the executable):\n" + tls.stdout + tls.stderr
    print(tls.stdout.strip())
    for _ in range(120):
        try:
            body = urllib.request.urlopen(base + "/health", timeout=2).read().decode()
            break
        except Exception:
            if proc.poll() is not None:
                raise SystemExit("executable exited early:\n" + (proc.stdout.read() or ""))
            time.sleep(0.5)
    else:
        raise SystemExit("server never answered /health")
    assert '"ok":true' in body.replace(" ", ""), body
    assert f'"version":"{expected_version}"' in body.replace(" ", ""), f"health reports wrong version (want {expected_version}): {body}"
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    opener.open(base + "/activate", data=urllib.parse.urlencode({"activation_key": "DA-NET"}).encode(), timeout=5)
    for path in ("/dashboard", "/", "/static/dashboard.js", "/static/audio/scan-loop.mp3", "/api/dashboard"):
        code = opener.open(base + path, timeout=5).status
        assert code == 200, (path, code)
    import json
    ai = json.loads(opener.open(base + "/api/ai/settings", timeout=5).read().decode())
    assert ai["ok"] and {p["id"] for p in ai["providers"]} == {"groq", "nvidia", "openrouter", "openai", "gemini"}, ai
    retired = {"gemini-2.5-flash", "gpt-4o-mini", "openai/gpt-4o-mini", "meta/llama-3.3-70b-instruct"}
    assert not retired & {p["default_model"] for p in ai["providers"]}, "a provider default is a retired model"
    print("smoke test passed:", exe)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
