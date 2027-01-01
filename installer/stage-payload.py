#!/usr/bin/env python3
"""Stage the data tree into the publish payload and write SHA256SUMS.txt.

    stage-payload.py <payload-dir> <data-dir>

Run after ``dotnet publish`` and before ``gen-wxs.py`` / ``make-setup-package.py``.

Why this exists: the release and package workflows published the app and the CLI
but never copied ``data/`` (signatures.json, manifest.json, keys/, ml-model.json)
into the payload directory, so the MSI and the setup package shipped without a
signature database. The same run also never produced SHA256SUMS.txt, which the
installer uses to verify the payload before copying (without it the integrity
check is skipped) and which tools/check-setup-package.ps1 requires.

Layout produced:
    <payload-dir>/data/...            (app reads data next to the exe)
    <payload-dir>/cli/data/...        (installed CLI works without a parent data dir)
    <payload-dir>/SHA256SUMS.txt      (<sha256>  <relative path>, two spaces)

The CLI sub-tree gets the data too: docs/RELEASE-CHECKLIST-FA.md requires it so
the installed command line tool works on its own.
"""
import hashlib
import os
import shutil
import sys

# Files that must never ship: local backups and the 65 MB threat-intel feed that
# .gitignore already excludes from the repository.
EXCLUDED = {
    "signatures.json.bak",
    "threat-intel.json",
    "kev-page-screenshot.png",
    "signature-coverage-report.md",
}


def copy_tree(src, dst, stats):
    for root, dirs, files in os.walk(src):
        dirs.sort()
        rel_root = os.path.relpath(root, src)
        target_root = dst if rel_root == "." else os.path.join(dst, rel_root)
        os.makedirs(target_root, exist_ok=True)
        for name in sorted(files):
            if name in EXCLUDED:
                stats["skipped"] += 1
                continue
            shutil.copy2(os.path.join(root, name), os.path.join(target_root, name))
            stats["copied"] += 1


def write_hash_manifest(payload):
    """Write SHA256SUMS.txt for every file in the payload (itself excluded)."""
    entries = []
    for root, dirs, files in os.walk(payload):
        dirs.sort()
        for name in sorted(files):
            if name == "SHA256SUMS.txt":
                continue
            full = os.path.join(root, name)
            rel = os.path.relpath(full, payload).replace(os.sep, "\\")
            h = hashlib.sha256()
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            entries.append(f"{h.hexdigest()}  {rel}")
    entries.sort()
    out = os.path.join(payload, "SHA256SUMS.txt")
    with open(out, "w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(entries) + "\n")
    return len(entries)


def main():
    if len(sys.argv) < 3:
        print("usage: stage-payload.py <payload-dir> <data-dir>", file=sys.stderr)
        return 2

    payload = os.path.abspath(sys.argv[1])
    data = os.path.abspath(sys.argv[2])

    if not os.path.isdir(payload):
        print(f"[error] payload directory not found: {payload}", file=sys.stderr)
        return 1
    if not os.path.isdir(data):
        print(f"[error] data directory not found: {data}", file=sys.stderr)
        return 1
    required = ("signatures.json", "manifest.json")
    for name in required:
        if not os.path.isfile(os.path.join(data, name)):
            print(f"[error] {name} missing from {data}", file=sys.stderr)
            return 1

    stats = {"copied": 0, "skipped": 0}
    copy_tree(data, os.path.join(payload, "data"), stats)
    cli = os.path.join(payload, "cli")
    if os.path.isdir(cli):
        copy_tree(data, os.path.join(cli, "data"), stats)
    else:
        print(f"[warn] cli directory not found under {payload}; skipping cli/data", file=sys.stderr)

    n = write_hash_manifest(payload)
    print(f"staged data into {payload} (copied {stats['copied']}, skipped {stats['skipped']})")
    print(f"wrote SHA256SUMS.txt with {n} entries")

    # Fail loudly rather than ship a package without a database.
    for probe in (os.path.join(payload, "data", "signatures.json"),
                  os.path.join(payload, "data", "manifest.json"),
                  os.path.join(payload, "data", "keys")):
        if not os.path.exists(probe):
            print(f"[error] staged payload is missing {probe}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
