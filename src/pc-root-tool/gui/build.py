#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the uhidroot desktop bundle with PyInstaller."""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description="Build uhidroot GUI with PyInstaller")
    parser.add_argument("--clean", action="store_true", help="clean build/dist before building")
    args = parser.parse_args()

    gui_dir = Path(__file__).resolve().parent
    tool_dir = gui_dir.parent
    root_py = tool_dir / "root.py"
    payloads = tool_dir / "payloads"
    assets = gui_dir / "assets"
    dist = gui_dir / "dist"
    work = gui_dir / "build"

    missing = [str(p) for p in (root_py, payloads, assets) if not p.exists()]
    if missing:
        raise SystemExit("Faltan rutas necesarias para el bundle: " + ", ".join(missing))

    try:
        subprocess.run([sys.executable, "-m", "PyInstaller", "--version"], check=True, stdout=subprocess.DEVNULL)
    except Exception:
        raise SystemExit("PyInstaller no está instalado. Instala requirements.txt: pip install -r requirements.txt")

    if args.clean:
        for d in (dist, work):
            shutil.rmtree(d, ignore_errors=True)

    sep = os.pathsep
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--name", "uhidroot",
        "--onedir",
        "--windowed",
        "--distpath", str(dist),
        "--workpath", str(work),
        "--specpath", str(gui_dir),
        "--paths", str(gui_dir),
        "--collect-data", "customtkinter",
        "--add-data", "%s%s%s" % (root_py, sep, "pc-root-tool"),
        "--add-data", "%s%s%s" % (payloads, sep, "pc-root-tool/payloads"),
        "--add-data", "%s%s%s" % (assets, sep, "assets"),
    ]
    if sys.platform == "darwin":
        icon = assets / "icon.icns"
        if icon.is_file():
            cmd += ["--icon", str(icon)]
        cmd += ["--osx-bundle-identifier", "com.cast131.uhidroot"]
    elif sys.platform.startswith("win"):
        icon = assets / "icon.ico"
        if icon.is_file():
            cmd += ["--icon", str(icon)]
    cmd.append(str(gui_dir / "main.py"))

    print("[*] Building uhidroot bundle...")
    print(" ".join(cmd))
    subprocess.run(cmd, check=True)

    print("[+] Build complete")
    if sys.platform == "darwin":
        app = dist / "uhidroot.app"
        plist_path = app / "Contents" / "Info.plist"
        if plist_path.is_file():
            import plistlib
            try:
                with plist_path.open("rb") as fp:
                    plist = plistlib.load(fp)
                plist["CFBundleShortVersionString"] = "1.0"
                plist["CFBundleVersion"] = "1"
                plist["CFBundleDisplayName"] = "uhidroot"
                with plist_path.open("wb") as fp:
                    plistlib.dump(plist, fp)
                subprocess.run(["codesign", "--force", "--deep", "--sign", "-", str(app)],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception as exc:
                print("[!] Could not update Info.plist/sign: %s" % exc)
        print("[+] macOS app bundle: %s" % app)
        print("    open \"%s\"" % app)
        print("    # Gatekeeper: ad-hoc signed locally; for distribution use Developer ID + notarization.")
    else:
        exe = dist / "uhidroot" / ("uhidroot.exe" if sys.platform.startswith("win") else "uhidroot")
        print("[+] Executable: %s" % exe)
    return 0


if __name__ == "__main__":
    sys.exit(main())
