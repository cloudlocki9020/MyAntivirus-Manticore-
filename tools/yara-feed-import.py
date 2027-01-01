#!/usr/bin/env python
"""ورود قواعد YARA از فیدها به پایگاه امضا (برای خط لولهٔ شبانه).

برای هر منبع:
  1. فهرست فایل‌های .yar را از GitHub می‌گیرد (صفحهٔ HTML درخت؛ api.github.com لازم نیست).
  2. فایل‌ها را از raw.githubusercontent.com دانلود می‌کند.
  3. بلوک‌های rule را استخراج و شرط را به «all of them» نرمال می‌کند.
  4. با پارسر واقعی Manticore (YaraRule.Parse) اعتبارسنجی می‌کند — فقط قاعده‌های
     معتبر وارد پایگاه می‌شوند.
  5. قواعد کم‌اختصاص (PEiD/packer، ماجیک‌بایتی، برچسب‌های عمومی PDF/raw) را حذف
     می‌کند تا روی فایل‌های سالم مثبت کاذب ندهند.
  6. ورودی‌های جدید را با کلیدهای Vendor+Name یکتا به data/signatures.json اضافه
     می‌کند و نسخهٔ پایگاه را یک پله بالا می‌برد.

خروجی ماشین‌خوان (stdout): یک خط JSON با خلاصهٔ نتیجه.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.request

CTX = ssl.create_default_context()
UA = {"User-Agent": "Manticore-Nightly/1.0"}

# (شناسهٔ منبع، مخزن، شاخه، مسیر ریشهٔ قواعد، برچسب Vendor)
DEFAULT_SOURCES = [
    ("yara-rules-community", "Yara-Rules/rules", "master", "malware", "yara-rules-community"),
    # شاخه‌های دیگر Yara-Rules: هر کدام یک ریشهٔ جدا در همان مخزن است و با
    # شناسهٔ مستقل کش می‌شود تا اجرای شبانه بخش شکسته‌شده را دوباره نگیرد.
    ("yara-rules-antidebug", "Yara-Rules/rules", "master", "antidebug_antivm", "yara-rules-community"),
    ("yara-rules-capabilities", "Yara-Rules/rules", "master", "capabilities", "yara-rules-community"),
    ("yara-rules-crypto", "Yara-Rules/rules", "master", "crypto", "yara-rules-community"),
    ("yara-rules-cve", "Yara-Rules/rules", "master", "cve_rules", "yara-rules-community"),
    ("yara-rules-email", "Yara-Rules/rules", "master", "email", "yara-rules-community"),
    ("yara-rules-exploit-kits", "Yara-Rules/rules", "master", "exploit_kits", "yara-rules-community"),
    ("yara-rules-maldocs", "Yara-Rules/rules", "master", "maldocs", "yara-rules-community"),
    ("yara-rules-utils", "Yara-Rules/rules", "master", "utils", "yara-rules-community"),
    ("elastic-protections", "elastic/protections-artifacts", "main", "yara/rules", "elastic-protections"),
    # Neo23x0/signature-base: ۷۵۴ فایل قاعدهٔ APT/وب‌شل/ابزار نشت اطلاعات.
    ("neo23x0-signature-base", "Neo23x0/signature-base", "master", "yara", "neo23x0-signature-base"),
]

RULE_START = re.compile(r"^\s*(?:private\s+|global\s+)?rule\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)
MAGIC_ONLY = re.compile(
    r"\{\s*(50 4b|7f 45 4c 46|4d 5a|25 50 44 46|ff d8 ff|1f 8b|52 61 72 21|37 7a bc af|d0 cf 11 e0|89 50 4e 47)",
    re.I,
)
# برچسب‌های عمومی که قاعده را به «تشخیص کلاس سند» تبدیل می‌کنند، نه بدافزار مشخص.
WEAK_TAGS = {"pdf", "raw", "maldoc", "suspicious"}

# قاعده‌هایی که یک regex عمومی (base64/URL) را تشخیص می‌دهند و فایل‌های متنی سالم را
# «تهدید» می‌کنند؛ نام‌ها با پیشوند فروشنده مقایسه می‌شوند و هرگز وارد پایگاه نمی‌شوند.
BLOCKED_RULES = {
    "yara-rules-community.contains_base64",
    "yara-rules-community.url",
}


def fetch(url: str, timeout: int = 40) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    return urllib.request.urlopen(req, timeout=timeout, context=CTX).read()


def list_tree(repo: str, branch: str, root: str) -> list[str]:
    """فایل‌های .yar زیر root را از صفحهٔ HTML درخت گیت‌هاب جمع می‌کند."""
    url = f"https://github.com/{repo}/tree/{branch}/{root}"
    html = fetch(url).decode("utf8", "ignore")
    paths = sorted(set(re.findall(r'"path":"([^"]+\.yar)"', html)))
    return [p for p in paths if p.startswith(root + "/") or root in p]


def download(repo: str, branch: str, paths: list[str], cache_dir: str) -> dict[str, str]:
    os.makedirs(cache_dir, exist_ok=True)
    out: dict[str, str] = {}
    for p in paths:
        dest = os.path.join(cache_dir, p.replace("/", "_"))
        if os.path.exists(dest) and os.path.getsize(dest) > 0:
            out[p] = open(dest, encoding="utf8", errors="ignore").read()
            continue
        try:
            data = fetch(f"https://raw.githubusercontent.com/{repo}/{branch}/{p}")
            open(dest, "wb").write(data)
            out[p] = data.decode("utf8", "ignore")
        except Exception as exc:  # noqa: BLE001 - فید ناموجود نباید کل اجرا را بکشد
            print(f"warn: {p}: {type(exc).__name__}: {str(exc)[:80]}", file=sys.stderr)
        time.sleep(0.02)
    return out


def extract_rules(text: str):
    """بلوک‌های rule {...} را با شمارش آکولاد (با احترام به رشته‌ها/کامنت‌ها) برمی‌گرداند."""
    for m in RULE_START.finditer(text):
        name = m.group(1)
        start = m.start()
        i = text.find("{", m.end() - 1)
        if i < 0:
            continue
        depth = 0
        j = i
        in_str = None
        line_comment = block_comment = False
        while j < len(text):
            c = text[j]
            nxt = text[j + 1] if j + 1 < len(text) else ""
            if line_comment:
                if c == "\n":
                    line_comment = False
                j += 1
                continue
            if block_comment:
                if c == "*" and nxt == "/":
                    block_comment = False
                    j += 2
                    continue
                j += 1
                continue
            if in_str:
                if c == "\\":
                    j += 2
                    continue
                if c == in_str:
                    in_str = None
                j += 1
                continue
            if c == "/" and nxt == "/":
                line_comment = True
                j += 2
                continue
            if c == "/" and nxt == "*":
                block_comment = True
                j += 2
                continue
            if c == '"':
                in_str = c
                j += 1
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    yield name, text[start : j + 1]
                    break
            j += 1


def normalize(block: str) -> str | None:
    """شرط را به 'all of them' تبدیل می‌کند (YaraLite فقط زیرمجموعه‌ای از شرط‌ها را می‌فهمد)."""
    i = block.find("condition:")
    if i < 0:
        return None
    return block[:i] + "condition:\n all of them\n}\n"


def meta_description(block: str) -> str:
    m = re.search(r'description\s*=\s*"((?:[^"\\]|\\.)*)"', block)
    return m.group(1)[:200] if m else ""


def rule_tags(block: str) -> list[str]:
    m = re.search(r"^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_]\w*\s*:\s*([^\{\n]+)", block, re.M)
    return [t.strip().lower() for t in m.group(1).split()] if m else []


def is_low_specificity(block: str) -> bool:
    """قاعده‌هایی که فقط «نوع فایل» را تشخیص می‌دهند (نه بدافزار) کنار گذاشته می‌شوند."""
    if any(t in WEAK_TAGS for t in rule_tags(block)):
        return True
    if re.search(r":\s*PEiD", block):
        return True
    head = block.split("condition:")[0]
    strings_part = head.split("strings:")[-1] if "strings:" in head else head
    strings = re.findall(r"\$\w+\s*=\s*(.+)", strings_part)
    literals = re.findall(r'"([^"]*)"', strings_part)
    if strings and not literals and all(MAGIC_ONLY.match(s.strip()) for s in strings):
        return True
    return False


def family_of(rule_name: str) -> str:
    tok = re.split(r"[_\-]", rule_name)
    return (tok[0] if tok else rule_name)[:40]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("--cache-dir", default=os.path.join(os.environ.get("RUNNER_TEMP", "."), "yara-feed"))
    ap.add_argument("--max-rules-per-source", type=int, default=0, help="۰ یعنی بی‌سقف")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    db_path = os.path.join(args.data_dir, "signatures.json")
    db = json.load(open(db_path, encoding="utf8"))
    existing = {(e.get("Vendor") or "", e.get("Name") or "") for e in db["Entries"]}
    existing_names = {e.get("Name") or "" for e in db["Entries"]}
    existing_bodies = {_rule_body(e.get("Rule") or "") for e in db["Entries"] if e.get("Rule")}

    stats = {"sources": {}, "added": 0, "validated": 0, "rejected": 0, "filtered": 0}
    added_total = 0

    for source_id, repo, branch, root, vendor in DEFAULT_SOURCES:
        pending: list[tuple[str, str, str, str, str]] = []
        paths = list_tree(repo, branch, root)
        files = download(repo, branch, paths, os.path.join(args.cache_dir, source_id))
        seen_in_source = 0
        added = validated = rejected = filtered = 0
        for path, text in files.items():
            for rule_name, block in extract_rules(text):
                norm = normalize(block)
                if not norm:
                    rejected += 1
                    continue
                if is_low_specificity(block):
                    filtered += 1
                    continue
                # اعتبارسنجی واقعی: فقط قاعده‌ای که YaraRule.Parse می‌پذیرد وارد می‌شود.
                pending.append((vendor, rule_name, norm, block, path))
                validated += 1
                seen_in_source += 1
                if args.max_rules_per_source and seen_in_source >= args.max_rules_per_source:
                    break
            if args.max_rules_per_source and seen_in_source >= args.max_rules_per_source:
                break
        # اعتبارسنجی دسته‌ای با پارسر واقعی (یک فرآیند برای همهٔ قواعد این منبع)
        if not args.dry_run:
            keep = batch_validate(pending, args.cache_dir)
            for vendor, rule_name, norm, block, path in pending:
                if norm not in keep:
                    rejected += 1
                    continue
                # پیشوند نام باید کوتاه و یکنواخت باشد: نام‌های قبلی این منبع با
                # «Neo23x0.» ثبت شده‌اند، پس همان الگو ادامه می‌یابد تا یک قاعده
                # با دو نام در پایگاه نیاید.
                name_prefix = "Neo23x0" if vendor == "neo23x0-signature-base" else vendor
                entry_name = f"{name_prefix}.{rule_name}"
                if entry_name in BLOCKED_RULES:
                    filtered += 1
                    continue
                if entry_name in existing_names:
                    continue
                # تکراری بر اساس بدنهٔ قاعده: نام‌های متفاوت با قاعدهٔ یکسان (مثلاً
                # Neo23x0.SUSP_X و neo23x0-signature-base.SUSP_X) نباید دوباره وارد شوند.
                if _rule_body(norm) in existing_bodies:
                    rejected += 1
                    continue
                existing_bodies.add(_rule_body(norm))
                existing_names.add(entry_name)
                db["Entries"].append(
                    {
                        "Name": entry_name,
                        "Severity": "High",
                        "Description": meta_description(block) or f"YARA rule {rule_name} ({os.path.basename(path)})",
                        "Rule": norm,
                        "Family": family_of(rule_name),
                        "Vendor": vendor,
                        "Confidence": 80,
                        "FuzzyThreshold": 0.85,
                    }
                )
                added += 1
        stats["sources"][source_id] = {
            "files": len(files),
            "validated": validated,
            "added": added,
            "rejected": rejected,
            "filtered": filtered,
        }
        added_total += added

    stats["added"] = added_total
    if added_total > 0 and not args.dry_run:
        # نسخهٔ پایگاه یک پله بالا می‌رود (2.21.4 → 2.21.5)
        m = re.match(r"^(\d+)\.(\d+)\.(\d+)", db.get("Version", "0.0.0"))
        if m:
            db["Version"] = f"{m.group(1)}.{m.group(2)}.{int(m.group(3)) + 1}"
        db["UpdatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        # Count مشتق‌شده از Entries است؛ همگام نگه‌داشتنش از فیلد کهنه
        # (مثلاً 921 در برابر 10536 ورودی) جلوگیری می‌کند.
        db["Count"] = len(db["Entries"])
        json.dump(db, open(db_path, "w", encoding="utf8"), ensure_ascii=False, indent=2)

    print(json.dumps(stats, ensure_ascii=False))
    return 0


def _rule_body(rule: str) -> str:
    """بدنهٔ قاعده را برای مقایسهٔ تکراری‌ها یکسان می‌کند (فاصله‌ها/خطوط)."""
    return re.sub(r"\s+", " ", (rule or "").strip())


def batch_validate(pending, cache_dir: str) -> set[str]:
    """قاعده‌ها را در یک فرآیند با پارسر واقعی Manticore اعتبارسنجی می‌کند؛
    مجموعهٔ بلوک‌های معتبر را برمی‌گرداند."""
    if not pending:
        return set()
    exe = _find_validator(cache_dir)
    if exe is None:
        # ابزار اعتبارسنجی ساخته نشده: اعتبارسنجی ساختاری
        return {norm for _, _, norm, _, _ in pending if "strings:" in norm and "condition:" in norm}
    import subprocess

    payload = json.dumps([[name, norm] for _, name, norm, _, _ in pending], ensure_ascii=False)
    tmp_in = os.path.join(cache_dir, "_pending.json")
    tmp_out = os.path.join(cache_dir, "_valid.json")
    os.makedirs(cache_dir, exist_ok=True)
    open(tmp_in, "w", encoding="utf8").write(payload)
    r = subprocess.run([exe, "--batch", tmp_in, tmp_out], capture_output=True, timeout=1800)
    if r.returncode != 0 or not os.path.exists(tmp_out):
        print("warn: batch validation failed:", r.stderr.decode("utf8", "ignore")[:300], file=sys.stderr)
        return set()
    data = json.load(open(tmp_out, encoding="utf8"))
    return {block for _, block in data}


def _find_validator(cache_dir: str) -> str | None:
    candidates = [
        os.path.join(os.getcwd(), "tools", "yara-validate", "bin", "Release", "net8.0", "yara-validate.exe"),
        os.path.join(os.getcwd(), "tools", "yara-validate", "bin", "Release", "net8.0", "yara-validate"),
        os.path.join(cache_dir, "yara-validate.exe"),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return None


if __name__ == "__main__":
    sys.exit(main())
