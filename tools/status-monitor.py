#!/usr/bin/env python3
"""Manticore status monitor: check the endpoints the product depends on, write
status.json, and update a small status page.

Usage:
    python tools/status-monitor.py [--out status.json] [--page landing/status.html]
                                   [--timeout 20] [--no-page]

Endpoints are the live services the product itself talks to: signature/feed
sources (data/feed-sources) plus the project's own GitHub release API. Every
check is a plain HTTPS GET with a short timeout; the script never fails the
build — a failed check is recorded as "down" in the JSON, not raised.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request

# هر ورودی: (id، برچسب، URL اصلی، URL جایگزین/آینه). اگر URL اصلی جواب نداد
# (قطعی، بلاک شبکه یا تغییر مسیر)، آینه امتحان می‌شود تا «سرویس از دسترس خارج»
# از «این شبکه به آن مسیر دسترسی ندارد» جدا شود. آینه‌ها همان چیزی هستند که
# Manticore خودش در زمان به‌روزرسانی می‌پسندد (raw.githubusercontent، jsDelivr).
CHECKS = [
    ("github-release-api", "GitHub Releases API",
     "https://api.github.com/repos/cloudlocki9020/MyAntivirus-Manticore-/releases/latest", None),
    ("github-advisories", "GitHub Security Advisories",
     "https://api.github.com/advisories?per_page=1", None),
    ("cisa-kev", "CISA KEV feed",
     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
     "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"),
    ("ipsum", "IPsum threat intel",
     "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/2.txt", None),
    ("yara-rules", "YARA-Rules community pack",
     "https://codeload.github.com/Yara-Rules/rules/tar.gz/refs/heads/master",
     "https://cdn.jsdelivr.net/gh/Yara-Rules/rules@master/index.yar"),
    ("elastic-yara", "Elastic protections YARA",
     "https://codeload.github.com/elastic/protections-artifacts/tar.gz/refs/heads/main",
     "https://cdn.jsdelivr.net/gh/elastic/protections-artifacts@main/yara/rules/Windows_Trojan_Emotet.yar"),
    ("eset-ioc", "ESET Malware IoCs",
     "https://codeload.github.com/eset/malware-ioc/tar.gz/refs/heads/master",
     "https://raw.githubusercontent.com/eset/malware-ioc/master/README.adoc"),
    ("cisco-talos", "Cisco Talos IoCs",
     "https://codeload.github.com/Cisco-Talos/IOCs/tar.gz/refs/heads/main",
     "https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/README.md"),
    ("feodo-tracker", "abuse.ch Feodo Tracker",
     "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", None),
    ("sslbl", "abuse.ch SSL Blacklist",
     "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt", None),
]


def _api_headers(url: str) -> dict:
    """برای api.github.com توکن را اضافه می‌کند (اگر در محیط باشد).

    بدون توکن، GitHub درخواست‌های ناشناس را ۶۰ بار در ساعت می‌پذیرد و بعد
    HTTP 403 برمی‌گرداند. صفحهٔ وضعیت همین را «degraded» ثبت می‌کرد و دو خطای
    قرمز دائمی نشان می‌داد، در حالی که سرویس سالم بود. با GITHUB_TOKEN
    (که در Actions همیشه هست) این دو بررسی دیگر به سقف ناشناس نمی‌خورند.
    """
    headers = {"User-Agent": "Manticore-StatusMonitor/1.0"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + token
        headers["X-GitHub-Api-Version"] = "2022-11-28"
    return headers


def probe(url: str, timeout: int) -> tuple[str, int | None, str]:
    """یک URL را می‌زند و (وضعیت، کد HTTP، خطا) برمی‌گرداند."""
    try:
        req = urllib.request.Request(url, headers=_api_headers(url))
        with urllib.request.urlopen(req, timeout=timeout) as r:
            r.read(64)
            return ("up" if 200 <= r.status < 400 else "down"), r.status, ""
    except urllib.error.HTTPError as e:
        # 404/403 از یک API گیت‌هاب یعنی سرویس بالاست ولی مسیر/مجوز نه.
        status = "degraded" if e.code in (403, 404, 429) else "down"
        return status, e.code, f"HTTP {e.code}"
    except Exception as e:  # noqa: BLE001 - a status check must never crash the run
        return "down", None, str(e)[:200]


def check(name: str, url: str, mirror: str | None, timeout: int) -> dict:
    started = dt.datetime.now(dt.timezone.utc)
    status, code, error = probe(url, timeout)
    used = url
    # اگر URL اصلی جواب نداد، آینه را امتحان کن: سرویس ممکن است سالم باشد و فقط
    # این مسیر/شبکه بسته باشد.
    if status == "down" and mirror:
        mirror_status, mirror_code, mirror_error = probe(mirror, timeout)
        if mirror_status == "up":
            return {"id": name, "url": mirror, "status": "up", "http": mirror_code,
                    "ms": int((dt.datetime.now(dt.timezone.utc) - started).total_seconds() * 1000),
                    "error": f"primary unreachable ({error}); mirror OK"}
        status, code, error = mirror_status, mirror_code, mirror_error
        used = mirror
    elapsed = (dt.datetime.now(dt.timezone.utc) - started).total_seconds()
    return {"id": name, "url": used, "status": status, "http": code,
            "ms": int(elapsed * 1000), "error": error}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="status.json")
    ap.add_argument("--page", default="landing/status.html")
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("--no-page", action="store_true")
    args = ap.parse_args()

    results = [check(name, url, mirror, args.timeout) for name, _label, url, mirror in CHECKS]
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    up = sum(1 for r in results if r["status"] == "up")
    degraded = sum(1 for r in results if r["status"] == "degraded")
    down = sum(1 for r in results if r["status"] == "down")
    payload = {
        "generated_at": now,
        "summary": {"up": up, "degraded": degraded, "down": down, "total": len(results)},
        "checks": results,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    print(f"status: up={up} degraded={degraded} down={down} total={len(results)} -> {args.out}")
    if not args.no_page:
        write_page(args.page, payload)
        print(f"status page -> {args.page}")
    return 0


def write_page(path: str, payload: dict) -> None:
    rows = []
    for c in payload["checks"]:
        label = {"up": "فعال", "degraded": "کند/محدود", "down": "از دسترس خارج"}[c["status"]]
        rows.append(
            f'<tr><td><code>{c["id"]}</code></td><td>{label}</td>'
            f'<td>{c["http"] if c["http"] is not None else "-"}</td><td>{c["ms"]} ms</td>'
            f'<td>{c["error"]}</td></tr>')
    s = payload["summary"]
    html = f"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<title>Manticore — وضعیت سرویس</title>
<style>
  body{{font-family:Tahoma,'Segoe UI',sans-serif;background:#0f1115;color:#e6e6e6;margin:0;padding:32px}}
  .wrap{{max-width:900px;margin:0 auto}}
  h1{{font-size:22px;margin:0 0 6px}}
  .sub{{color:#9aa0a6;font-size:13px;margin:0 0 20px}}
  .cards{{display:flex;gap:12px;margin:0 0 22px}}
  .card{{flex:1;background:#171a21;border:1px solid #262b36;border-radius:10px;padding:14px}}
  .card b{{display:block;font-size:22px}}
  .up{{color:#4ade80}} .degraded{{color:#fbbf24}} .down{{color:#f87171}}
  table{{width:100%;border-collapse:collapse;background:#171a21;border:1px solid #262b36;border-radius:10px;overflow:hidden}}
  th,td{{padding:9px 12px;border-bottom:1px solid #222833;font-size:13px;text-align:right}}
  th{{background:#1c2028;color:#c9ced6}}
  code{{font-family:Consolas,monospace;font-size:12px;color:#93c5fd}}
  .note{{margin-top:16px;font-size:12px;color:#9aa0a6;line-height:1.7}}
</style>
</head>
<body><div class="wrap">
  <h1>Manticore Security Suite — وضعیت سرویس</h1>
  <p class="sub">آخرین بررسی: {payload["generated_at"]} · منابعی که محصول به آن‌ها وابسته است</p>
  <div class="cards">
    <div class="card"><b class="up">{s["up"]}</b>فعال</div>
    <div class="card"><b class="degraded">{s["degraded"]}</b>کند/محدود</div>
    <div class="card"><b class="down">{s["down"]}</b>از دسترس خارج</div>
    <div class="card"><b>{s["total"]}</b>کل منابع</div>
  </div>
  <table>
    <tr><th>منبع</th><th>وضعیت</th><th>کد HTTP</th><th>زمان پاسخ</th><th>خطا</th></tr>
    {''.join(rows)}
  </table>
  <p class="note">این صفحه با <code>tools/status-monitor.py</code> ساخته می‌شود و در
  <code>.github/workflows/status-page.yml</code> هر ۳۰ دقیقه به‌روز می‌شود.
  SLA سطح Enterprise: پاسخ اولیه ۲۴ ساعته (قراردادی؛ در <code>docs/SLA-FA.md</code> آمده است).</p>
</div></body></html>
"""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)


if __name__ == "__main__":
    sys.exit(main())
