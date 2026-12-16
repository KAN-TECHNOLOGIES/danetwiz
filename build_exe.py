#!/usr/bin/env python3
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
SEP = os.pathsep


def main():
    with_scapy = "--with-scapy" in sys.argv
    for d in ("build", "dist"):
        shutil.rmtree(d, ignore_errors=True)
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--onefile", "--name", "danet", "--console",
           "--add-data", f"templates{SEP}templates", "--add-data", f"static{SEP}static",
           "--add-data", f"data{os.sep}vulnerability_feed.json{SEP}data",
           "--add-data", f"VERSION{SEP}.", "--add-data", f".env.example{SEP}.",
           "--collect-data", "certifi"]
    for mod in ("tkinter", "PyQt5", "PyQt6", "PySide6", "numpy", "pandas", "matplotlib", "webview"):
        cmd += ["--exclude-module", mod]
    cmd += (["--collect-submodules", "scapy.layers", "--hidden-import", "scapy.all"] if with_scapy
            else ["--exclude-module", "scapy"])
    cmd.append("desktop.py")
    print("+", " ".join(cmd))
    subprocess.check_call(cmd)
    exe = os.path.join("dist", "danet.exe" if os.name == "nt" else "danet")
    print(f"\nBuilt {exe}: {os.path.getsize(exe) / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
