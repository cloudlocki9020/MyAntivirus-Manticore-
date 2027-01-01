#!/usr/bin/env python3
"""Assemble the standalone Manticore setup package.

    make-setup-package.py <app-publish-dir> <setup-publish-dir> <output-dir> [version]

Layout of the result (dist/Manticore-Setup-<version>-win64/):
    ManticoreSetup.exe        the installer UI (self-contained)
    payload/                  the app tree that gets copied to the install folder
        Manticore.exe, *.dll, cli/ (when the publish includes it), data/ ...
    README.txt

The installer copies payload/ to the chosen folder and registers the product
in Add/Remove Programs, so the program is uninstallable from the Control Panel
without an MSI.
"""
import hashlib
import os
import shutil
import sys

SKIP = {"ManticoreSetup.exe", "ManticoreSetup.dll", "ManticoreSetup.pdb"}


def main():
    app, setup, out = sys.argv[1], sys.argv[2], sys.argv[3]
    version = sys.argv[4] if len(sys.argv) > 4 else "2.24.0"

    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(out)

    # 1) the installer UI: every file published for Manticore.Setup
    n_setup = 0
    for root, _, files in os.walk(setup):
        for f in files:
            src = os.path.join(root, f)
            rel = os.path.relpath(src, setup)
            dst = os.path.join(out, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            n_setup += 1

    # 2) the app payload
    payload = os.path.join(out, "payload")
    os.makedirs(payload)
    n_payload = 0
    for root, _, files in os.walk(app):
        for f in files:
            src = os.path.join(root, f)
            rel = os.path.relpath(src, app)
            if rel.split(os.sep)[0] in SKIP:
                continue
            dst = os.path.join(payload, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            n_payload += 1

    # 3) SHA256SUMS.txt — Install.cmd پیش از کپی، هش Manticore.exe را با این فایل
    #    مقایسه می‌کند؛ پس مانیفست باید در کنار برنامه (ریشهٔ بستهٔ پرتابل) باشد.
    sums = os.path.join(app, "SHA256SUMS.txt")
    if os.path.isfile(sums):
        shutil.copy2(sums, os.path.join(payload, "SHA256SUMS.txt"))

    readme = os.path.join(out, "README.txt")
    with open(readme, "w", encoding="utf-8") as fh:
        fh.write(
            f"Manticore Security Suite {version} - setup package\n"
            "==================================================\n\n"
            "Run ManticoreSetup.exe to install. The installer lets you pick the\n"
            "installation folder and what to install (command line tool, desktop\n"
            "shortcut, start with Windows, launch after install).\n\n"
            "The product is registered in Control Panel > Programs and Features\n"
            "('Manticore Security Suite'), so it can be uninstalled from there.\n"
            "To uninstall from a command line:\n\n"
            "    ManticoreSetup.exe --uninstall \"C:\\Program Files\\Manticore\"\n\n"
            "Everything that gets installed lives in the payload\\ folder next to\n"
            "ManticoreSetup.exe; keep the two together.\n\n"
            "Third-party components\n"
            "-----------------------\n"
            "WinDivert (packet redirection) is bundled unmodified:\n"
            "    payload\\WinDivert.dll, payload\\WinDivert64.sys\n"
            "    payload\\WinDivert-LICENSE.txt   (LGPLv3 / GPLv2, see the file)\n"
            "    payload\\WinDivert-VERSION.txt, payload\\WinDivert-README.md\n"
            "WinDivert is (c) Basil Fierz and contributors; see its LICENSE file for\n"
            "the full terms. Manticore links against it as a separate, unmodified\n"
            "binary; the licence text ships with every installed copy.\n")

    print(f"setup files={n_setup} payload files={n_payload} -> {out}")


if __name__ == "__main__":
    main()
