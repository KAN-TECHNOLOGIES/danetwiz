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
try:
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
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    opener.open(base + "/activate", data=urllib.parse.urlencode({"activation_key": "DA-NET"}).encode(), timeout=5)
    for path in ("/dashboard", "/", "/static/dashboard.js", "/static/audio/scan-loop.mp3", "/api/dashboard"):
        code = opener.open(base + path, timeout=5).status
        assert code == 200, (path, code)
    print("smoke test passed:", exe)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
