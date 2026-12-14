import os
import sys
from pathlib import Path


def frozen():
    return bool(getattr(sys, "frozen", False))


def resource_dir():
    if frozen():
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parent


def home_dir():
    override = os.environ.get("DANET_HOME", "").strip()
    if override:
        base = Path(override).expanduser()
    elif frozen() and os.name == "nt":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming") / "DANET"
    elif frozen():
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "danet"
    else:
        base = Path(__file__).resolve().parent
    base.mkdir(parents=True, exist_ok=True)
    return base


def data_dir():
    d = home_dir() / "data"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d
