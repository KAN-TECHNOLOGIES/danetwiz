#!/usr/bin/env python3
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
if not getattr(sys, "frozen", False):
    os.chdir(HERE)
    sys.path.insert(0, HERE)
os.environ.setdefault("DANET_HOST", "127.0.0.1")


def version():
    try:
        from paths import resource_dir
        return (resource_dir() / "VERSION").read_text().strip()
    except OSError:
        return "unknown"


def free_port(preferred):
    for port in (preferred, 0):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return s.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("No free local port available.")


def cpu_flags():
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("flags"):
                    return set(line.split(":", 1)[1].split())
    except OSError:
        pass
    return set()


def qt_webengine_supported():
    flags = cpu_flags()
    return not flags or {"sse4_1", "sse4_2", "popcnt"} <= flags


def open_interface(url):
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge", "brave-browser"):
        exe = shutil.which(name)
        if exe:
            try:
                flags = ["--no-sandbox"] if hasattr(os, "geteuid") and os.geteuid() == 0 else []
                subprocess.Popen([exe, f"--app={url}", "--window-size=1440,900", *flags],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except OSError:
                continue
    import webbrowser
    return bool(webbrowser.open(url))


def try_native_window(url):
    try:
        import webview
    except ImportError:
        print("[danet] pywebview is not installed; using the browser instead.")
        return False
    backend = os.environ.get("PYWEBVIEW_GUI", "")
    if backend in ("", "qt") and not qt_webengine_supported() and not _has_gtk():
        print("[danet] This CPU lacks SSE4.2/POPCNT (needed by Qt WebEngine); using the browser instead.")
        return False
    try:
        webview.settings["ALLOW_DOWNLOADS"] = True
        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    except Exception:
        pass
    webview.create_window("DANET WIZ", url, width=1440, height=900, min_size=(1000, 640), text_select=True)
    webview.start(gui="gtk" if _has_gtk() and not backend else (backend or None))
    return True


def _has_gtk():
    try:
        import gi
        return True
    except ImportError:
        return False


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--version" in argv:
        print(f"DANET WIZ {version()}")
        return 0
    if "--selftest-tls" in argv:
        # Used by CI on the built executables: proves HTTPS to AI providers has a CA bundle to verify against.
        import ai_providers
        loaded = ai_providers._ssl_context().cert_store_stats().get("x509_ca", 0)
        print(f"[danet] TLS self-test: {loaded} trusted CA certificates loaded")
        return 0 if loaded > 0 else 1
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--no-sandbox")

    preferred = int(os.environ.get("DANET_WIZ_PORT", os.environ.get("BANET_PORT", "5000")))
    if "--port" in argv:
        try:
            preferred = int(argv[argv.index("--port") + 1])
        except (IndexError, ValueError):
            print("--port needs a number"); return 2
    port = free_port(preferred)
    os.environ["DANET_WIZ_PORT"] = str(port)


    from paths import home_dir, resource_dir
    env_file, example = home_dir() / ".env", resource_dir() / ".env.example"
    if not env_file.exists() and example.exists():
        try:
            shutil.copyfile(example, env_file)
            env_file.chmod(0o600)
        except OSError:
            pass

    import app as danet
    from werkzeug.serving import make_server

    server = make_server("127.0.0.1", port, danet.app, threaded=True)
    threading.Thread(target=server.serve_forever, name="danet-server", daemon=True).start()
    url = f"http://127.0.0.1:{port}/dashboard"
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1).read()
            break
        except Exception:
            time.sleep(0.1)
    print(f"[danet] DANET WIZ {version()} running at {url}")
    print(f"[danet] data folder: {home_dir()}   (Ctrl+C to stop)")

    if "--window" in argv and try_native_window(url):
        server.shutdown()
        return 0
    if "--no-browser" not in argv:
        open_interface(url)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
