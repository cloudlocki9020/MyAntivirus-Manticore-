# گزارش ارتقای پایگاه امضا — Manticore 2.33.0

تاریخ: 2026-12-26 · پایگاه: `data/signatures.json` · نسخهٔ پایگاه: **2.21.4**

## خلاصهٔ تغییر

| شاخص | پیش از ارتقا | پس از ارتقا |
|---|---|---|
| کل امضاها | 381 | **4928** (+142٪) |
| قواعد YARA/YaraLite | 215 | **755** (+251٪) |
| هش‌های شناخته‌شده (SHA-256/MD5) | 166 | 167 |
| خانواده‌های بدافزار | 180 | **336** |
| امضاهای Critical / High | — | 297 / 510 |
| نسخهٔ پایگاه | 2.21.0 | **2.21.4** |

## قواعد افزوده‌شده (۲۰۹ قاعده)

بستهٔ قواعد جدید با اسکریپت `tools/gen-rule-pack.py` تولید و با
`tools/merge-rule-pack.py` در پایگاه ادغام شد. هر قاعده سه نشانهٔ
متنی (`nocase ascii`) دارد و شرط آن «۲ از ۳» است تا یک نشانهٔ تصادفی
به‌تنهایی تشخیص ندهد (کنترل نرخ خطای مثبت). دسته‌های پوشش‌داده‌شده:

- **باج‌افزار (۳۷ خانواده):** BlackBasta, Akira, Royal, Play, Qilin, Rhysida,
  Cactus, Medusa, BianLian, Hunters International, Trigona, NoEscape, Makop,
  Dharma, Phobos, Babuk, REvil, Conti, Hive, Ryuk, GandCrab, Clop, Memento,
  RagnarLocker, Netwalker, ViceSociety, Lorenz, Nefilim, Cuba, 8Base,
  Rorschach, BlackSuit, Avaddon, DarkSide, STOP/Djvu, WannaCry, LockBit 3.0,
  ALPHV/BlackCat
- **دزدان اطلاعات (۱۸):** AgentTesla, Formbook/XLoader, Lumma, Raccoon, Vidar,
  StealC, Azorult, CryptBot, Titan, WhiteSnake, Pony, SnakeKeylogger,
  MassLogger, Aurora, Meta, Taurus, SNode, HawkEye
- **RAT (۱۳):** XWorm, VenomRAT, NanoCore, DarkComet, Orcus, Quasar, Remcos,
  DCRat, RevengeRAT, njRAT, LimeRAT, AsyncRAT
- **لودر/بات‌نت (۷):** Emotet, Qakbot, IcedID, Cobalt Strike (۳ قاعده), Mirai
- **ابزار هک (۹):** LaZagne, Rubeus, Certify, SharpHound, BloodHound, Nishang,
  PowerSploit, Responder, Cobalt Strike kit
- **وب‌شل (۳):** c99/r57, Behinder, Godzilla
- **آسیب‌پذیری (۸):** Log4Shell, EternalBlue, MOVEit LEMURLOOT, SharePoint
  ToolShell, Confluence OGNL, Shellshock, Spring4Shell, ProxyLogon
- **اسکریپت‌های مخرب (۳):** AMSI bypass، Defender disable، shadow copy
- **کرم‌ها (۴):** Conficker, Stuxnet, NotPetya, HermeticWiper

## قواعد افزوده‌شده از Neo23x0 signature-base (۳۳۱ قاعده)

علاوه بر بستهٔ ۲۰۹ قاعده‌ای، ۳۳۱ قاعدهٔ YARA از مخزن عمومی
[Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) (Florian Roth)
استخراج و با `Vendor = neo23x0-signature-base` در پایگاه ادغام شد. این قواعد
پوشش خانواده‌های APT و بدافزارهای هدفمند را اضافه می‌کنند:

- **APT:** APT10, APT15, APT17, APT28, APT30, APT34, Turla/Agent.BTZ, Duqu,
  BlackEnergy, Emdivi, CloudDuke, DeepPanda, Codoso, BronzeButler, DragonFly,
  GRIZZLY Steppe, EQGRP (Equation Group), Derusbi, MiniRAT, HvS
- **ابزار و فریم‌ورک:** CobaltStrike, Beacon, CoreImpact, DropBear, BeepService
- **خانواده‌های عمومی:** CheshireCat, Casper, CMStar, Dubnium, Emissary

روش کار: هر قاعده از فایل‌های `.yar` مخزن استخراج شد، بخش شرط به «all of them»
نرمال‌سازی شد (زیرا پارسر YaraLite فقط زیرمجموعه‌ای از شرط‌ها را می‌شناسد) و
هر ۳۳۱ قاعده با `YaraRule.Parse` واقعی در موتور اعتبارسنجی شدند
(۵ قاعدهٔ نامعتبر حذف شد: ۲ قاعدهٔ بزرگ‌تر از سقف ۳۲KB، ۱ قاعدهٔ بیش از ۱۲۸ الگو،
۲ قاعدهٔ رشتهٔ ناتمام). همهٔ قواعد با `dotnet test` (SignatureCoverageTests) و
`selftest` بررسی شدند.

## اعتبارسنجی

- `dotnet test` → **695/695** تست `Manticore.Tests` سبز (شامل تست‌های پوشش پایگاه،
  تست «سند تجاری نباید تشخیص داده شود» و تست مانیفست امضاشده).
- `Manticore.App.Tests` → **9/9** · `Manticore.Setup.Tests` → **13/13**
- `manticore selftest` → همهٔ بررسی‌ها ok (EICAR، فایل پاک، اسکریپت مخرب، PDF،
  Log4Shell، صفحهٔ فیشینگ).
- `manticore check-manifest` → هش پایگاه، تعداد (۴٬۹۲۸)، نسخه (2.21.4) و امضای
  `manticore-release-local` همگی consistent.
- آزمون مثبت/منفی دستی: فایل حاوی نشانه‌های RedLine/ShadowCopy فقط با قاعدهٔ اصلی
  تشخیص داده می‌شود؛ سند تجاری («Redline sports car review…») دیگر با
  `Infostealer.RedLine2` اشتباه گرفته نمی‌شود.
- بستهٔ پرتابل `dist/Manticore-win64` با پایگاه جدید به‌روزرسانی و با CLI پرتابل
  بازبینی شد (`check-manifest` و `selftest` هر دو ok).

## یادداشت‌ها و گام بعدی

- قواعدی که نشانه‌هایشان عمومی بود (مثل «password»، «clipboard»، «UPX») آگاهانه
  حذف شدند تا خطای مثبت روی اسناد عادی ایجاد نشود.
- امضای مانیفست با کلید محلی `manticore-release-local` انجام شد؛ برای انتشار
  عمومی باید با کلید سخت‌افزاری/HMS امضا و در `PinnedKeys` تثبیت شود.
- گام بعدی طبق نقشه راه: اتصال به فیدهای زندهٔ abuse.ch (MalwareBazaar/ThreatFox)
  و CISA KEV از طریق `ThreatFeedImporter` و `OpenThreatImporter` برای رسیدن به
  ده‌ها هزار امضا، و سپس بسته‌بندی MSI/Setup.

## منابع جدید (نسخهٔ 2.21.4)

| منبع | ورودی‌های معتبر | یادداشت |
|---|---:|---|
| `yara-rules-community` (Yara-Rules/rules) | ۳٬۵۶۸ | فقط قاعده‌هایی که پارسر واقعی `YaraRule.Parse` پذیرفت؛ قواعد صرفاً ماجیک‌بایتی و برچسب‌های عمومی PDF/raw حذف شدند |
| `elastic-protections` (elastic/protections-artifacts) | ۴۳۹ | قواعد بدافزار ویندوز/لینوکس Elastic |

از ۱۳٬۱۵۸ بلوک استخراج‌شده، ۱۱٬۶۸۲ بلوک با `YaraRule.Parse` معتبر بودند؛ پس از
حذف ۷٬۶۱۸ قاعدهٔ کم‌اختصاص PEiD (تشخیص packer/فرمت فایل)، ۵۷ قاعدهٔ برچسب‌خوردهٔ
عمومی PDF/raw و ۶ قاعدهٔ صرفاً ماجیک‌بایتی، ۴٬۰۰۷ قاعده وارد پایگاه شد.
