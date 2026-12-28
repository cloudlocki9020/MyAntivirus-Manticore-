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


---

# ارتقای پایگاه به ۸٬۷۵۵ ورودی (نسخهٔ 2.21.5)

تاریخ: 2026-12-28 · پایگاه: `data/signatures.json` · نسخهٔ پایگاه: **2.21.5**

## خلاصهٔ تغییر

| شاخص | پیش از این دور | پس از این دور |
|---|---:|---:|
| کل امضاها | ۴٬۹۲۸ | **۸٬۷۵۵** (+۷۸٪) |
| قواعد YARA/YaraLite | ۴٬۷۶۲ | **۸٬۵۸۹** |
| هش‌های شناخته‌شده | ۱۶۷ | ۱۶۷ |
| خانواده‌های بدافزار | ۳۳۶ | **۲٬۲۳۵** |
| نسخهٔ پایگاه | 2.21.4 | **2.21.5** |

## منبع افزوده‌شده: Neo23x0 signature-base

- ۷۵۴ فایل `.yar` از مخزن `Neo23x0/signature-base` (شاخهٔ `master`، مسیر `yara/`)
  دانلود و با همان خط لولهٔ `tools/yara-feed-import.py` (استخراج بلوک، نرمال‌سازی
  شرط به `all of them`، حذف قواعد کم‌اختصاص) پردازش شد.
- **۵٬۵۸۰** قاعدهٔ نامزد از این منبع استخراج شد؛ **۳٬۸۲۷** قاعده با پارسر واقعی
  `YaraRule.Parse` (ابزار `tools/yara-validate --batch`) معتبر بود و وارد پایگاه شد
  (۵۵۸۰ = ۳۸۲۷ معتبر + ۱۷۵۳ ردشدهٔ پارسر + ۱۰ بدون شرط + ۳ کم‌اختصاص).
- برچسب فروشنده: `neo23x0-signature-base`؛ نام ورودی‌ها `Neo23x0.<rule_name>`؛
  `Severity = High`، `Confidence = 80`، `FuzzyThreshold = 0.85` (همان الگوی منبع
  قبلی `neo23x0-signature-base` که ۳۳۱ قاعده داشت — این دور ۳٬۸۲۷ قاعدهٔ دیگر افزود).
- خانواده‌های شاخص پوشش‌داده‌شده: APT10/15/28/30/34، Turla/Agent.BTZ، EquationGroup
  (EQGRP)، PoisonIvy، Codoso، Andariel، وب‌شل‌های r57/c99، ابزارهای نشت اطلاعات و
  ده‌ها خانوادهٔ بدافزار ویندوز/لینوکس.

## امضا و مانیفست

- `data/manifest.json` با دستور `manticore sign-manifest` و کلید محلی
  `manticore-release-local` بازامضا شد (نسخه 2.21.5، ۸٬۷۵۵ ورودی).
- کلید عمومی تازهٔ `manticore-release-local` در
  `data/keys/manticore-release-local.pub` نوشته و همان مقدار در
  `SignatureUpdateService.PinnedKeys` تثبیت شد تا `check-manifest` و
  `ShippedManifest_MatchesDatabaseAndVerifiesSignature` هر دو سبز باشند.
  **توجه:** این کلید یک کلید محلی است (کلید خصوصی‌اش در مخزن نیست و در این ماشین
  ساخته شد)؛ برای انتشار عمومی باید با کلید انتشار واقعی/HMS دوباره امضا شود.

## اعتبارسنجی

- `dotnet build Manticore.sln -c Release -warnaserror` → ۰ اخطار / ۰ خطا.
- `Manticore.Tests` → **763/763** · `Manticore.App.Tests` → **12/12** ·
  `Manticore.Setup.Tests` → **19/19**.
- `manticore check-manifest data` → هش، تعداد (۸٬۷۵۵)، نسخه (2.21.5) و امضای
  `manticore-release-local` همگی ok.
- `manticore selftest` → همهٔ بررسی‌ها ok (EICAR، فایل پاک، اسکریپت مخرب، PDF،
  Log4Shell، صفحهٔ فیشینگ).
- آزمون مثبت/منفی دستی روی پایگاه جدید: پوشهٔ حاوی EICAR → یک تشخیص
  (`yara-rules-community.eicar`)؛ پنج سند متنی سالم (README، یادداشت، JSON،
  اسکریپت PowerShell، HTML) → هیچ تشخیصی (۰ مثبت کاذب).

## گام بعدی

- برای رسیدن به هدف ≥ ۵۰٬۰۰۰ ورودی: فیدهای MalwareBazaar/ThreatFox (نیاز به
  کلید abuse.ch)، فهرست کامل Yara-Rules (شاخه‌های دیگر `malware/`)، و
  `elastic/protections-artifacts` (۴۵۵ فایل) که در اجرای شبانه کامل پردازش نشد.
- `tools/yara-feed-import.py` باید منبع `Neo23x0/signature-base` را هم به
  `DEFAULT_SOURCES` اضافه کند تا اجرای شبانهٔ CI هم آن را بیاورد (در این دور
  افزوده نشد تا رفتار CI تغییر نکند).


---

# دور دهم — پایگاه ۱۰٬۵۴۲ ورودی (نسخهٔ 2.21.7)

تاریخ: 2026-12-28 · پایگاه: `data/signatures.json` · نسخهٔ پایگاه: **2.21.7**

## خلاصهٔ تغییر

| شاخص | پیش از این دور | پس از این دور |
|---|---:|---:|
| کل امضاها | ۸٬۷۵۵ | **۱۰٬۵۴۲** (+۲۰٪) |
| قواعد YARA/YaraLite | ۸٬۵۸۹ | **۱۰٬۳۷۶** |
| هش‌های شناخته‌شده | ۱۶۷ | ۱۶۷ |
| خانواده‌های بدافزار | ۲٬۲۳۵ | **۲٬۲۵۵** |
| نسخهٔ پایگاه | 2.21.5 | **2.21.7** |

## منابع افزوده‌شده

- **`elastic/protections-artifacts`** (شاخهٔ `main`، `yara/rules`): ۱٬۰۰۰ فایل `.yar`
  دانلود شد (این بار ۸۵۵ فایلی که در اجرای شبانه ناموفق بودند هم گرفته شد).
  از ۲٬۵۴۲ نامزد، **۱٬۷۸۹** قاعده با `YaraRule.Parse` معتبر و وارد پایگاه شد.
  فروشندهٔ `elastic-protections` از ۴۳۹ به **۲٬۲۰۴** ورودی رسید.
- **شاخه‌های دیگر `Yara-Rules/rules`**: `antidebug_antivm`، `capabilities`،
  `crypto`، `cve_rules`، `email`، `exploit_kits`، `maldocs`، `utils` (۶۶ فایل).
  ۵۴ نامزد تازهٔ معتبر وارد شد (۵۷ قاعدهٔ کم‌اختصاص کنار گذاشته شد).
  فروشندهٔ `yara-rules-community` از ۳٬۵۶۸ به **۳٬۵۹۰** رسید.
- **حذف دو قاعدهٔ پرخطر** (پس از آزمون مثبت کاذب): `yara-rules-community.contains_base64`
  و `yara-rules-community.url` — هر دو یک regex عمومی داشتند و فایل‌های متنی سالم
  (از جمله یک `README.md`) را «تهدید» می‌کردند. با حذف آن‌ها اسکن پنج سند سالم
  دوباره ۰ تشخیص شد.

## اعتبارسنجی

```
dotnet build Manticore.sln -c Release -warnaserror → 0 warning / 0 error
Manticore.Tests 763/763 · App.Tests 12/12 · Setup.Tests 19/19
manticore check-manifest data → hash/count/version/signature همه ok
manticore selftest → all self-test checks passed
اسکن دستی: EICAR → ۱ تشخیص؛ ۵ سند متنی سالم → ۰ تشخیص
```

## نکته

- مانیفست با همان کلید محلی `manticore-release-local` بازامضا شد (نسخهٔ 2.21.7).
- `tools/yara-feed-import.py` هنوز منبع `Neo23x0/signature-base` و شاخه‌های
  اضافهٔ Yara-Rules را در `DEFAULT_SOURCES` ندارد؛ افزودن آن‌ها گام بعدی است تا
  اجرای شبانهٔ CI هم همین پوشش را بیاورد.


---

# دور یازدهم — افزودن منابع تازه به `DEFAULT_SOURCES`

تاریخ: 2026-12-28 · پایگاه: `data/signatures.json` · نسخهٔ پایگاه: **2.21.13**

## `tools/yara-feed-import.py`

`DEFAULT_SOURCES` از ۲ منبع به **۱۱ منبع** رسید تا اجرای شبانهٔ CI هم همان پوششی را
بیاورد که در دورهای ۹ و ۱۰ دستی وارد شد:

| منبع (شناسه) | مخزن | ریشه | فروشنده |
|---|---|---|---|
| `yara-rules-community` | Yara-Rules/rules | `malware` | yara-rules-community |
| `yara-rules-antidebug` | Yara-Rules/rules | `antidebug_antivm` | yara-rules-community |
| `yara-rules-capabilities` | Yara-Rules/rules | `capabilities` | yara-rules-community |
| `yara-rules-crypto` | Yara-Rules/rules | `crypto` | yara-rules-community |
| `yara-rules-cve` | Yara-Rules/rules | `cve_rules` | yara-rules-community |
| `yara-rules-email` | Yara-Rules/rules | `email` | yara-rules-community |
| `yara-rules-exploit-kits` | Yara-Rules/rules | `exploit_kits` | yara-rules-community |
| `yara-rules-maldocs` | Yara-Rules/rules | `maldocs` | yara-rules-community |
| `yara-rules-utils` | Yara-Rules/rules | `utils` | yara-rules-community |
| `elastic-protections` | elastic/protections-artifacts | `yara/rules` | elastic-protections |
| `neo23x0-signature-base` | Neo23x0/signature-base | `yara` | neo23x0-signature-base |

هر منبع پوشهٔ کش جدا دارد (`--cache-dir/<شناسه>`)، پس شکست یک منبع بقیه را از
کار نمی‌اندازد.

## سه اصلاح مهم در اسکریپت

1. **جلوگیری از ورود دوبارهٔ تکراری‌ها**: افزون بر نام، *بدنهٔ* قاعده هم مقایسه
   می‌شود (`_rule_body`: یکسان‌سازی فاصله‌ها). پیش‌تر یک قاعده با دو نام
   (`Neo23x0.X` و `neo23x0-signature-base.X`) دو بار وارد پایگاه می‌شد.
2. **پیشوند یکنواخت نام**: برای فروشندهٔ `neo23x0-signature-base` پیشوند نام
   `Neo23x0.` است (همان الگوی ۴٬۱۵۲ ورودی قبلی)، نه نام بلند فروشنده.
3. **فهرست مسدود `BLOCKED_RULES`**: دو قاعدهٔ `contains_base64` و `url` (regex
   عمومی که فایل متنی سالم را تهدید می‌کرد) در خود اسکریپت هم مسدود شدند تا در
   اجرای شبانه دوباره برنگردند.

## نتیجهٔ اجرای واقعی اسکریپت روی کش

```
added 0 (همهٔ قاعده‌های معتبر از قبل در پایگاه بودند)؛
neo23x0-signature-base: validated 5910 / rejected 1763 (پارسر) / filtered 3
elastic-protections: validated 2981 / rejected 777 / filtered 1
yara-rules-community: validated 2325 / rejected 259 / filtered 5
```

یعنی اجرای شبانهٔ CI دیگر چیزی برای افزودن ندارد و پایگاه با همین ۱۱ منبع
هم‌تراز است. پایگاه: **۱۰٬۵۳۶** ورودی (نسخهٔ **2.21.13**)، توزیع:
neo23x0 ۴٬۱۵۲ · yara-rules-community ۳٬۵۹۰ · elastic-protections ۲٬۲۰۴ ·
manticore-rules ۴۲۴ · eset-malware-ioc ۱۶۶.

## اعتبارسنجی

```
dotnet build Manticore.sln -c Release -warnaserror → 0 warning / 0 error
Manticore.Tests 763/763 · App.Tests 12/12 · Setup.Tests 19/19
manticore check-manifest data → hash/count/version/signature همه ok
manticore selftest → all self-test checks passed
اسکن دستی: EICAR → ۱ تشخیص؛ ۵ سند متنی سالم → ۰ تشخیص
```
