#!/usr/bin/env python3
"""ادغام بستهٔ قواعد (data/rules-pack.json) در پایگاه امضا (data/signatures.json).

قواعد جدید با نام یکتا اضافه می‌شوند، نسخهٔ پایگاه یک شمارهٔ کوچک بالا می‌رود
و UpdatedAt به‌روز می‌شود. هش‌های تکراری حذف نمی‌شوند (بسته فقط قاعده است).

  python tools/merge-rule-pack.py [--pack data/rules-pack.json] [--db data/signatures.json]
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def bump_version(version: str) -> str:
    parts = version.split(".")
    while len(parts) < 3:
        parts.append("0")
    try:
        parts[-1] = str(int(parts[-1]) + 1)
    except ValueError:
        parts[-1] = "1"
    return ".".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pack", default=str(ROOT / "data" / "rules-pack.json"))
    ap.add_argument("--db", default=str(ROOT / "data" / "signatures.json"))
    args = ap.parse_args()

    pack = json.loads(Path(args.pack).read_text(encoding="utf-8"))
    db_path = Path(args.db)
    db = json.loads(db_path.read_text(encoding="utf-8"))
    entries = db.get("Entries", [])
    existing = {e.get("Name", "").lower() for e in entries}

    added = 0
    for e in pack:
        name = e.get("Name", "")
        if not name or name.lower() in existing:
            continue
        entries.append(e)
        existing.add(name.lower())
        added += 1

    db["Entries"] = entries
    db["Count"] = len(entries)
    db["Version"] = bump_version(db.get("Version", "0.0.0"))
    db["UpdatedAt"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    db_path.write_text(json.dumps(db, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"added {added} entries; total {len(entries)}; version {db['Version']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
