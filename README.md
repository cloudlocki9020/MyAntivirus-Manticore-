# Manticore Security Suite

> **کاربر/مشتری:** صفحهٔ محصول در [`README-PRODUCT.md`](README-PRODUCT.md) است
> (چه می‌کند، سطح‌ها، نصب، پشتیبانی، EULA/Privacy). این فایل مستند مهندسی است.

Manticore is a Windows security suite (WPF app + CLI) with a signature and behavior engine, real-time file protection, a stateful firewall with packet inspection, threat management, and signed threat-feed updates. The solution targets .NET 8 and builds on Linux for cross-compilation and tests, and runs on Windows x64.

## Layout

- `src/Manticore.Core` — detection engine: signature database, ML model over PE features (`MlModel`), central policy (`Policy/CentralPolicy.cs`), YaraLite rule matcher (text/hex/regex patterns, `pe.is_pe`/`pe.number_of_sections`/`pe.imports`, `at`/`in` offsets, magic/filesize, hash lookups), PE/document analyzers, script deobfuscation, CVE/phishing/worm/memory heuristics, quarantine, settings, threat management and behavioral anomaly engine.
- `src/Manticore.Realtime` — real-time protection (`FileSystemWatcher`), AMSI scanner, ETW session/decoder, kernel minifilter protocol, ransomware canary/behavior guard, network behavior monitor, automated response executor.
- `src/Manticore.Firewall` — stateful packet filter, deep packet inspector, WFP rule builder, WinDivert sensor, TLS ClientHello/proxy inspection, TCP/IP hardening and connection monitor.
- `src/Manticore.Update` — signed manifest verification (ECDSA P-256), threat-feed updater (43 configured sources: 38 public + 5 keyed), ClamAV/YARA/advisory importers, automatic update service, SAML/SSO assertion service (`SamlService`), license/seats and product update installer.
- `native/minifilter/` — Windows kernel minifilter source (protocol, INF and user-mode client); built and signed separately with the WDK on Windows.
- `src/Manticore.App` — WPF UI (dashboard, scans, firewall, quarantine, updates, settings, about, Web Doctor).
- `src/Manticore.Cli` — command-line scanner and administration tool.
- `data/` — shipped signature database (`signatures.json`), signed manifest (`manifest.json`) and public signing key (`keys/`).
- `installer/` — MSI build scripts (`build-msi.sh`, `gen-wxs.py`).
- `tests/Manticore.Tests` — xUnit suite (engine, rules, signatures, firewall, settings, hardening, threat feeds, ML model, central policy, SSO/SAML, keyed-feed selection).

## Build and test

```bash
dotnet test tests/Manticore.Tests/Manticore.Tests.csproj -c Release -v minimal
dotnet build src/Manticore.App/Manticore.App.csproj -c Release
dotnet build src/Manticore.Cli/Manticore.Cli.csproj -c Release
```

Windows publish:

```bash
dotnet publish src/Manticore.App/Manticore.App.csproj -c Release -r win-x64 --self-contained true -o dist/Manticore-win64
dotnet publish src/Manticore.Cli/Manticore.Cli.csproj -c Release -r win-x64 --self-contained true -o dist/Manticore-win64/cli
```

MSI packaging (requires `wixl`):

```bash
bash installer/build-msi.sh
```

## CLI

```bash
manticore scan <path> [--mode Quick|Full|Custom] [--action Quarantine|Delete|LogOnly]
manticore netdoctor check | fix | run
manticore compact-db [data-dir] [--intel]   # پایگاه JSON را به .mcd و اینتل را به MCI1 فشرده می‌کند
manticore feed-ids [--public|--keyed|--keyed-ready]   # فهرست فیدها؛ keyed-ready آن‌هایی که رازشان تنظیم است
manticore central status | apply | report | aggregate <dir> [--out <file.json>] [--data-dir <dir>] [--license <license.json>]
manticore sso metadata <entity-id> <acs-url> | request <idp-url> <acs-url> <sp-entity-id> | verify <assertion.xml> <idp-cert.b64>
manticore sign-release <release.json> <private.pem> <key-id>
manticore app-update [check|download] [source]
```

`netdoctor` is the command-line form of the Web Doctor page — see
[`manticore netdoctor`](#manticore-netdoctor) below.

## Signature database

`data/signatures.json` holds entries with a text pattern, YARA-lite rule, SHA-256, MD5, imphash, fuzzy hash and/or `filesize` bounds. Rules support `ascii`/`nocase`/`wide` strings, hex patterns with `??` wildcards, regex patterns (`/re/i`, `s`, `nocase`, `wide`, `fullword`), `filesize`, `magic`, `pe.is_pe`, `pe.number_of_sections`, `$x at <offset>` and `$x in (<start>..<end>)`. Rules are evaluated highest severity and confidence first. The shipped database is signed in `data/manifest.json`; updates are verified against `data/keys/`.

Scan limits: 128 MiB per file, 3 nested archive levels, 32 MiB per archive entry, 64 MiB expansion budget. Rule and pattern matching use Aho-Corasick anchor indexes with no time/pattern cap; files above 64 MiB use on-the-fly case folding so nocase rules still match.

## Known limits

- Real-time protection runs in user mode (`FileSystemWatcher`) plus AMSI/ETW/WFP/WinDivert/TLS components where the Windows host provides them; the kernel minifilter is built in CI: the `Driver (WDK build)` workflow (`driver.yml`) compiles `native/minifilter/ManticoreMinifilter.vcxproj` with the WDK on a Windows runner and uploads the `.sys`/`.inf` as the `minifilter-driver` artifact. Signing it needs an EV certificate and Microsoft Attestation Signing (docs/code-signing.md); the unsigned driver is not installed by any package.
- The Windows-only runtime layers (AMSI, ETW, WFP, WinDivert, TLS inspection, minifilter driver) are covered by unit tests on Linux and are live-tested on a real Windows host by the `windows-layers` job: it runs `manticore probe --json` and fails the build if `amsi`, `tls` or `firewall` does not report `ok`. Layers that need an elevated console or the signed driver (`etw`, `wfp`, `minifilter`, `rawsocket`, `windivert`) are recorded in the `probe-evidence` artifact; on a non-elevated runner they fail with error 5/50 and are not build gates.
- Authenticode signing of the produced EXE/DLL/MSI is wired into `release.yml` (signing happens before the zip/MSI/setup package is built, and the MSI is signed too); it only runs when the `SIGNING_CERT_PFX` / `SIGNING_CERT_PASSWORD` secrets are configured, and the repository does not ship a certificate. Binary self-update is implemented end to end: `release.json` is ECDSA-signed, `ProductUpdateInstaller` verifies the package hash and requires a valid Authenticode signature on every EXE/DLL/SYS, pins the publisher by default (`ExpectedSignerSubject` defaults to `DefaultSignerSubject`, overridable with `MANTICORE_SIGNER_SUBJECT`), keeps a backup for rollback, and the app restarts itself after a successful install. Until a signing certificate exists the self-update path rejects the unsigned payloads it downloads (by design).
- The shipped signature database has 10,546 entries (v2.21.14, signed manifest kept valid — re-sign `manifest.json` with the release key when the database changes); detection coverage grows by importing the 43 configured public/vendor feeds, whose entries are merged into an unsigned `+feeds` database while signed base updates remain manifest-verified.
- The ML classifier (`src/Manticore.Core/Detection/MlModel.cs`) is a logistic-regression model over 12 static PE features trained by `tools/train-ml-model.py` (600 samples, accuracy 0.9917, TPR 0.990, FPR 0.0067) and shipped as `data/ml-model.json`; its SHA-256 is pinned in `manifest.json` as `ml_model_sha256`. It is a small corpus model, not a live sandbox: memory analysis remains heuristic.
- Five feeds are keyed (abuse.ch MalwareBazaar export, ThreatFox, Feodo Tracker, SSLBL, OTX pulses) and stay skipped, with a note in the run log, until `MANTICORE_ABUSECH_AUTH_KEY` / `MANTICORE_OTX_API_KEY` are set as repository secrets; the 38 public feeds run on every nightly refresh.
- Some proprietary vendors (Kaspersky, QuickHeal, BullGuard) publish no public signature/IOC feed; vendor feeds with explicit public repositories (ESET, SophosLabs, Bitdefender, Gen Digital, WithSecure, NortonLifeLock, Unit 42, Mandiant, Intezer) are configured.
- Document inspection decodes PDF stream filters FlateDecode, ASCIIHexDecode, ASCII85Decode, LZWDecode and RunLengthDecode (including filter chains such as `[/ASCII85Decode /FlateDecode]`). Encrypted PDFs: a document that opens with an empty password (Standard security handler, RC4, AES-128 `/AESV2` and AES-256 `/AESV3` V5/R6) is decrypted for scanning; a document with a real password is reported as `Info.PDF.Encrypted` (not clean) and its stream contents stay unread. Other stream filters (CCITTFax, DCT/JPEG, JBIG2, JPX) are not decoded because they carry image data, not text.

Documentation: `docs/SECURITY.md` (threat model, guarantees and vulnerability
disclosure policy), `CHANGELOG.md` (release history),
`docs/Manticore-Technical-Assessment-2.37.3-FA.md` (Persian, current) and
`...-2.37.3-EN.md` (English, current), their PDFs `...-2.37.2-FA.pdf` /
`...-2.37.2-EN.pdf` (the last rendered PDFs; the 2.37.3 PDFs are rendered from
the same sources on the release machine),
`docs/RELEASE-NOTES-2.37.3-FA.md`, `docs/SLA-FA.md` (service levels),
`docs/COMMERCIAL-ROADMAP-FA.md` (roadmap and open items),
`landing/status.html` + `status.json` (live status of the feed sources) and
`docs/Manticore-Vendor-Signature-Sources-FA.pdf`.

## Live probe of the Windows layers

`manticore probe` opens each Windows-only layer once, exercises it and closes it again, printing what actually happened on the machine (no persistent change is left behind). `manticore layers` is now an alias for the same command:

```bash
manticore probe                # all layers
manticore probe amsi           # amsi.dll + managed classifier
manticore probe etw            # real-time ETW session (needs an elevated console)
manticore probe wfp            # WFP engine + a narrow TEST-NET-3 rule, then sublayer removal
manticore probe minifilter     # kernel minifilter port
manticore probe rawsocket      # LivePacketSensor raw socket
manticore probe windivert      # WinDivert capture driver
manticore probe tls            # TLS inspection proxy (start, root CA, stop)
manticore probe firewall       # Windows Firewall profiles + rule count
manticore probe --json         # machine-readable report (schema manticore.probe/1)
```

Exit code: `0` all requested layers ok, `2` failed with an elevated console,
`3` failed while unelevated (i.e. re-run as administrator for a full check).
The legacy `layers` name never returns 3, so existing scripts keep working.

Reading the output:

| Layer | `[ok]` | `[info]` / `[fail]` meaning |
| --- | --- | --- |
| AMSI | amsi.dll initialized, clean content passes, EICAR and `amsiInitFailed` flagged | `AmsiInitialize failed: 0x80070103` means amsi.dll loaded but no AMSI provider is registered (or AMSI is disabled); the managed fallback still flags EICAR and bypass strings |
| ETW | real-time session delivered process/DNS events | `Failed to start ETW session: 5` (access denied) means the console is not elevated |
| WFP | engine opened, test rule installed and sublayer removed | `FwpmEngineOpen0 failed: Win32 error 50` is the same elevation issue |
| Minifilter | port `\ManticoreMinifilterPort` connected | expected unless `native/minifilter` was built with the WDK and installed |
| Raw sockets | sensor started and stopped cleanly | requires an elevated console; binding a raw socket is denied otherwise |
| WinDivert | driver loaded, capture started | `WinDivert.dll` + `WinDivert64.sys` are bundled from `third_party/windivert` (WinDivert 2.2.2, LGPLv3/GPLv2) and copied next to the executable by the build |

The probe lives in `src/Manticore.Cli/ProbeCommand.cs`; the fail-soft behaviour it checks is covered by `tests/Manticore.Tests/WindowsLayerProbeTests.cs` and `tests/Manticore.Tests/CliProbeTests.cs`.

## Re-signing `manifest.json` (own signing key)

The shipped database is signed with the release key (`manticore-release-2027q1`, pinned in `SignatureUpdateService.PinnedKeys`); its private key is not in the repository, so any change to `data/signatures.json` (new entries, bumped `Version`/`UpdatedAt`) invalidates the shipped manifest and `ShippedManifest_MatchesDatabaseAndVerifiesSignature` will fail. Use your own key instead:

```bash
# 1) one-off: generate an ECDSA P-256 key pair (keep the .pem private, never commit it)
openssl ecparam -name prime256v1 -genkey -noout -out mykey.pem
openssl ec -in mykey.pem -pubout -out mykey.pub

# 2) after every change to data/signatures.json, re-sign the manifest:
manticore sign-manifest mykey.pem my-key-id data

# 3) the command writes data/manifest.json (version, published_at, sha256, entry_count
#    taken from the database) and data/keys/my-key-id.pub next to the other keys.
dotnet test tests/Manticore.Tests/Manticore.Tests.csproj -c Release --filter RootkitSignatureTests
```

`sign-manifest` takes the private key as a PEM file (`PKCS#8` or SEC1), the key id that will appear in `signing_key_id`, and an optional data folder (default: the same folder the CLI resolves). It never prints or copies the private key; only the public key is written into `data/keys/`. The signature is ECDSA P-256 over `SignatureUpdateService.CanonicalPayload(manifest)` — `version`, lower-case `database_sha256`, `published_at` in round-trip UTC (`O`) format, `entry_count` and (from `manifest_version` 3) the lower-case `ml_model_sha256`, joined by newlines — the same payload `UpdateAsync` verifies before accepting an update. `sign-manifest` writes `manifest_version: 3`, so the ML model weights are covered by the signature; manifests at version `2` (four fields, no model hash) and legacy unsigned-hash manifests are still accepted so existing clients keep working. A manifest signed with a key whose `.pub` is not in `data/keys/` is rejected by the updater with `Unknown signing key`.

## 2.37.3 — سخت‌سازی امنیتی: COM فایروال، پاکت تنظیمات با کلید واقعی، یک اجراکنندهٔ فرایند

* **فایروال از COM (نه PowerShell اول)**: `WindowsFirewallCom` با late-bound
  `INetFwPolicy2`/`INetFwRule` (بدون interop و بدون `dynamic`) مسیر اصلی
  خواندن/نوشتن قواعد، وضعیت پروفایل‌ها، مسدودسازی برنامه و آدرس شد؛ PowerShell
  فقط پشتیبان است و `-EncodedCommand` هم حذف شد (اسکریپت با فایل موقت و `-File`).
* **پاکت یکپارچگی تنظیمات با کلید واقعی**: HMAC-SHA256 با راز تصادفی ۳۲ بایتی در
  `settings.key` کنار `settings.json` (روی ویندوز با DPAPI کاربر جاری)، پیشوند
  `manticore-settings-sig-v2:`. پاکت v1 (مشتق از مسیر) هنوز پذیرفته و در اولین
  ذخیره ارتقا می‌یابد؛ حذف کلید = دست‌کاری.
* **`ChildProcess` مشترک**: خواندن هم‌زمان stdout/stderr، مهلت واقعی، کشتن درخت
  فرایند و آرگومان‌ها با `ArgumentList`؛ Hardening، Vulnerability، NetworkDoctor،
  ScheduledScanTask و SmartFirewall به آن منتقل شدند.
* **دکتر وب**: فایل `hosts` مستقیم خوانده می‌شود (نه `cmd /c type`).
* **`SeatLease.ReadVerified`** برای کلید بازنشسته/ناشناخته پیام مشخص می‌دهد
  (`LastReadError`) به‌جای `null` بی‌صدا.

## 2.37.2 — هم‌ترازی نسخه‌ها

* **نسخهٔ بسته‌ها**: `Directory.Build.props`، `installer/Manticore.wxs` و
  `tools/check-setup-package.ps1` از ۲٫۳۷٫۰ به ۲٫۳۷٫۲ به‌روز شد تا نسخهٔ داخلی
  بسته‌ها با نام بسته و تگ یکی باشد.
* **مستندات**: ارجاع‌های نسخه در README به‌صورت «سند ۲٫۳۷٫۰» صریح شد و
  چک‌لیست انتشار به ۲٫۳۷٫۲ به‌روز شد؛ یادداشت شد که `manifest.json` همراه
  مخزن فیلد `ml_model_sha256` را ندارد و بازامضای آن کلید خصوصی انتشار می‌خواهد.

## 2.37.1 — ساخت واقعی درایور مینی‌فیلتر در CI

* **`.sys` ساخته می‌شود**: جاب `Driver (WDK build)` روی `v2.36.0`/`v2.37.0`
  قرمز بود. اصلاح‌ها: کشف `msbuild` با `vswhere` (رانر حالا VS 18 دارد)،
  `WindowsTargetPlatformVersion` دقیق (`10.0.26100.0`)، `DriverKitTaskVersion=17.0`
  (targets نسخهٔ ۱۸٫۰ می‌خواست)، `PMANTICORE_MESSAGE`، امضای
  `ManticoreUnload`، حذف timeout نامعتبر از `ZwReadFile`، لینک `FltMgr.lib` از
  گروه‌های کتابخانهٔ targets درایور، و خاموش کردن `SIGNTASK` (امضا در CI نیست).
* جاب سبز است و `.sys`/`.inf` را به‌عنوان آرتیفکت `minifilter-driver` نگه
  می‌دارد؛ امضای EV/Attestation همچنان محیطی است و درایور امضانشده در هیچ
  بسته‌ای نصب نمی‌شود.

## 2.37.0 — RunLengthDecode و مستندات تازه

* **RunLengthDecode**: فیلتر `/RunLengthDecode` (و `/RL`) حالا در
  `PdfSearchableText` رمزگشایی می‌شود؛ پیش‌تر streamهای RunLength فقط به‌عنوان
  بایت خام دیده می‌شدند و یافته‌های داخلشان (مثل `/JavaScript`) از دست می‌رفت.
* **مستندات**: سند Technical Assessment ۲٫۳۷٫۰ (FA/EN)، یادداشت انتشار و
  به‌روزرسانی ارجاع‌های نسخه در README.

## 2.36.0 — ناشر پیش‌فرضِ pin‌شدهٔ به‌روزرسانی

* **پین ناشر بدون نیاز به متغیر محیطی**: `ProductUpdateInstaller.ExpectedSignerSubject`
  حالا پیش‌فرض `DefaultSignerSubject` («Manticore») را دارد؛ پس حتی وقتی
  `MANTICORE_SIGNER_SUBJECT` تنظیم نشده، بستهٔ به‌روزرسانی امضاشده با گواهی شخص
  ثالث رد می‌شود. با ست‌کردن متغیر محیطی یا `ExpectedSignerSubject` می‌توان
  ناشر دیگری (مثلاً گواهی EV) را pin کرد. دو تست در `ProductUpdateInstallerTests`.

## 2.35.0 — رفع محدودیت‌های شناخته‌شده

* **امضای Authenticode در CI**: مرحلهٔ «Sign binaries» در `release.yml` به قبل از
  ساخت MSI/zip منتقل شد و حالا `Manticore*.exe|dll` در `dist/Manticore-win64` و
  خودِ `.msi` را با `signtool` امضا می‌کند (مشروط به `SIGNING_CERT_PFX` /
  `SIGNING_CERT_PASSWORD`؛ بدون secret بیلد سبز می‌ماند). پیش‌تر امضا بعد از
  بسته‌بندی بود و بسته‌ها باینری امضانشده داشتند.
* **پین‌کردن ناشر به‌روزرسانی**: `ProductUpdateInstaller.ExpectedSignerSubject`
  (یا متغیر محیطی `MANTICORE_SIGNER_SUBJECT`) امضای Authenticode بسته را فقط
  «معتبر» نمی‌بیند، بلکه ناشر را هم با `SignatureVerification.GetSignerSubject`
  می‌سنجد؛ ناشر غیرمنتظره = رد بسته. دو تست در `ProductUpdateInstallerTests`.
* **راه‌اندازی مجدد خودکار پس از به‌روزرسانی برنامه**: پس از جایگزینی فایل‌ها،
  `MainWindow.Updates.cs` یک `cmd.exe` مخفی با `timeout /t 2` اجرا می‌کند و
  برنامه را دوباره باز می‌کند (با `ProcessStartInfo.ArgumentList` تا نقل‌قول مسیر
  تزریق‌پذیر نباشد).
* **دروازهٔ CI برای لایه‌های ویندوزی**: جاب `windows-layers` در `ci.yml` حالا
  واقعاً نتیجهٔ `manticore probe --json` را می‌خواند و اگر `amsi`، `tls` یا
  `firewall` «ok» نباشند بیلد شکست می‌خورد؛ لایه‌های نیازمند Administrator/درایور
  فقط در آرتیفکت `probe-evidence` گزارش می‌شوند.
* **درایور مینی‌فیلتر قابل‌ساخت**: `native/minifilter/ManticoreMinifilter.vcxproj`
  (WDK 10 / `WindowsKernelModeDriver10.0`) و `.github/workflows/driver.yml` که با
  MSBuild روی ویندوز `.sys`/`.inf` می‌سازد و آرتیفکت می‌دهد؛ امضای درایور همچنان
  بیرون از CI است (نیازمند گواهی EV/attestation).
* **PDF: زنجیرهٔ فیلترها و رمزنگاری**: `DocumentAnalyzer` حالا `/Filter`های
  زنجیره‌ای را به ترتیب اعمال می‌کند (`FlateDecode`، `ASCIIHexDecode`،
  `ASCII85Decode`، `LZWDecode` با EarlyChange) و سند رمزدار با رمز خالی را با
  Standard security handler باز می‌کند (RC4، AES-128 `/AESV2`، AES-256 `/AESV3`
  با R5/R6)؛ سندی که رمز واقعی می‌خواهد به‌جای «پاک» با یافتهٔ
  `Info.PDF.Encrypted` گزارش می‌شود. هفت تست جدید در `PdfRtfDocumentTests`.
* **نسخهٔ محصول به ۲٫۳۵٫۰** در `Directory.Build.props`، `installer/Manticore.wxs` و
  `tools/check-setup-package.ps1`.

## 2.34.0 — سخت‌سازی امنیتی

* **نسخهٔ محصول به ۲٫۳۴٫۰** در `Directory.Build.props` (AssemblyVersion/FileVersion هم
  به‌روز شد) و بسته‌های `dist/`: `Manticore-2.34.0-win64.zip` (پرتابل)،
  `Manticore-2.34.0-win64.msi` (WiX v3) و `Manticore-Setup-2.34.0-win64.zip` (نصاب
  WPF + payload). `tools/check-setup-package.ps1` → `PACKAGE OK` (۳۵ هش، ۳۶ فایل
  payload) و استخراج MSI با `msiexec /a` نسخهٔ ۲٫۳۴٫۰ و `selftest` سالم را نشان داد.
* **دور سخت‌سازی امنیتی**: تأیید امضا بدون fallback متغیر محیطی، سقف GunZip
  (`BoundedGunZip`)، احراز هویت مرز مینی‌فیلتر، `ExclusionPolicy`، `SettingsIntegrity`،
  `DeviceIdentity`، بودجهٔ regex، سخت‌سازی به‌روزرسانی باینری و بررسی یکپارچگی payload
  نصاب — جزئیات و شاهد هر مورد در `CHANGELOG.md` (بخش `[2.34.0]`) و `PATCH-REPORT.md`.
* **قابلیت‌های تجاری نسخه**: مدل ML آموزش‌دیده (`MlModel`، ۱۲ ویژگی PE،
  `data/ml-model.json`، دقت ۰٫۹۹۱۷ روی ۶۰۰ نمونه، هش `ml_model_sha256` در مانیفست)،
  سیاست مرکزی (`CentralPolicy`/`CentralReport` + `manticore central
  status|apply|report|aggregate`، فقط با قابلیت `central-policy` سطح Enterprise)،
  SSO/SAML (`SamlService` + `manticore sso metadata|request|verify`)، صفحهٔ وضعیت و
  SLA (`tools/status-monitor.py`، `.github/workflows/status-page.yml` هر ۳۰ دقیقه،
  `landing/status.html`، `docs/SLA-FA.md`)، و فیدهای کلیددار
  (`manticore feed-ids --keyed|--keyed-ready` + گام «Run authenticated feeds» در
  `nightly-feed`). جزئیات در `docs/RELEASE-NOTES-2.37.0-FA.md` و
  `docs/COMMERCIAL-ROADMAP-FA.md`.
* **فیدها و پایش**: ۴۳ منبع پیکربندی‌شده (۳۸ عمومی + ۵ کلیددار)؛ `spamhaus-edrop`
  حذف شد چون Spamhaus آن را در DROP ادغام کرده و فایلش دیگر CIDR ندارد.
  `tools/status-monitor.py` برای هر منبع یک آینه دارد (raw.githubusercontent،
  jsDelivr) و `.github/workflows/feed-probe.yml` هر روز ۰۵:۳۰ UTC همان URLها را
  از رانر گیت‌هاب می‌زند و در صورت کد غیر ۲۰۰ خطا می‌دهد. آخرین اجرای شبانه:
  ۳۸/۴۳ منبع، +۳۴٬۴۷۱ امضا، بدون هیچ منبع شکست‌خورده.
* **تست‌ها**: ۸۱۲ تست در `Manticore.Tests` (جاب `build-test`) به‌علاوهٔ ۱۲ تست
  `Manticore.App.Tests` و ۱۹ تست `Manticore.Setup.Tests` در جاب `windows-test`؛
  هر سه جاب CI سبز (اجرای `52578038680` روی `f8ece80e`).
* **امضا و انتشار**: دستور `manticore sign-release` و مرحلهٔ امضای `release.json` در
  `release.yml`؛ همهٔ `uses:`ها با SHA چهل‌رقمی pin شدند.

## 2.33.0 — ریلیز بسته‌بندی (بدون تغییر رفتاری)

* **نسخهٔ محصول به ۲٫۳۳٫۰** در `Directory.Build.props` (AssemblyVersion/FileVersion هم
  به‌روز شد) و بسته‌های `dist/`: `Manticore-2.33.0-win64.zip` (پرتابل)،
  `Manticore-2.33.0-win64.msi` (WiX v3) و `Manticore-Setup-2.33.0-win64.zip` (نصاب
  WPF + payload). `tools/check-setup-package.ps1` → `PACKAGE OK` و استخراج MSI با
  `msiexec /a` نسخهٔ ۲٫۳۳٫۰ و `selftest`/`compact-db`/`scan` سالم را نشان داد.
* **بنر CLI دیگر نسخهٔ دستی ندارد**: `manticore --version` عدد نسخه را از
  `AssemblyVersion` می‌خواند (`Program.ProductVersion`)؛ قبلاً رشتهٔ ثابت
  «engine 2.32.0» جا می‌ماند.
* همان محتوای بخش‌های ۴۲ تا ۴۴ (لایه‌های حفاظتی در UI، `.mcd`/`MCI1`، سیاست
  Untrusted/Confidence، ایندکس rule-fold) با تست‌های CI سبز (۵۹۲/۵۹۲).

## 2.32.0 — رفع باگ‌های زندهٔ اجرا (بازبینی روی سیستم واقعی)

* **`IndexOutOfRangeException`/`ArgumentOutOfRangeException` در `MatchRules`**: تطبیق
  قواعد با `Rules`/ایندکس‌های پایگاه مسابقه می‌کرد؛ `ReleaseIndexes` حالا زیر همان
  قفل `_indexGate` اجرا می‌شود و `MatchRules`/`MatchPlainPatterns` عکس‌برداری کامل
  (قواعد، سه ایندکس، فهرست الگوها) زیر قفل می‌گیرند. سه تست هم‌زمانی در
  `IndexConcurrencyRegressionTests` این را نگه می‌دارند.
* **رگکس «همه‌گیر» در فیدها** (`yara-rules.domain` با `/([\w\.-]+)/`): هر فایل متنی
  سالم را تهدید می‌کرد و خروجی CLI را کد ۲ می‌کرد. `YaraRule.IsCatchAllRegex` چنین
  الگوهایی را در زمان تجزیه رد می‌کند (`CatchAllRegexRegressionTests`).
* **سوئیچ `--multi-instance`** برای اجرای یک نمونهٔ دوم هنگام دیباگ (پیش‌فرض: همان
  تک‌نمونه‌ای قبلی).

* **بستهٔ نصب ۲.۳۲.۰** (`dist/Manticore-Setup-2.32.0-win64.zip`): `ManticoreSetup.exe` (نصاب
  WPF خودکفا، net8.0-windows) + `payload/` (برنامه، `cli/`، `data/`) ساخته و با
  `tools/check-setup-package.ps1` بررسی شد؛ `./publish.sh` هر دو بستهٔ اپ و setup را می‌سازد.
* **پشتیبانی `.mcd` و فشرده‌سازی اینتل تهدید**: همهٔ مسیرهای بارگذاری پایگاه
  (`ResolveDatabaseFile`: اول `signatures.mcd`، سپس `signatures.json`) و قالب
  فشردهٔ `MCI1` برای `threat-intel.json` (`ThreatIntelCodec`)؛ `ThreatFeedUpdater`
  با `CompactStorage` و دستور `manticore compact-db [data-dir] [--intel]`.
  روی دادهٔ واقعی مخزن: پایگاه ۱۴۸٬۶۸۷ → ۲۵٬۹۰۵ بایت (۸۳٪) و اینتل
  ۶۵٬۰۶۶٬۹۳۷ → ۴٬۶۱۶٬۸۴۵ بایت (۹۳٪) کوچک‌تر.
* **دو باگ ایندکس اینتل**: نوع‌های `sha256_hash`/`md5_hash`/`sha1_hash` فیدها در
  ایندکس هش ثبت می‌شوند (قبلاً به‌عنوان دامنه)، و `Match` برخورد هش را برای
  فایل‌های خالی هم انجام می‌دهد.
* **تنظیمات زنده**: `SandboxAnalysisEnabled`/`MemoryAnalysisEnabled`/`StaticDeepScanEnabled`
  به لایه‌های واقعی وصل شدند، `EdrSelfDefense` با `MemorySnapshot` (سقف ۲MiB) حافظهٔ
  پروسه‌ها را می‌خواند، و کارت «لایه‌های حفاظتی پیشرفته» وضعیت را در UI نشان می‌دهد.
* **سیاست `Untrusted`/`Confidence`**: امضای بدون اعتماد با اطمینان کمتر از ۵۰ یک پله
  تنزل می‌یابد (`UntrustedConfidencePolicyTests`).

## 2.32.0 — Installer and CLI hardening

* **Installer (`Manticore.Setup`)**: `InstallCli` is now honoured — when it is off
  the `cli/` payload files are skipped (13 of 26 in a staged package) and the
  install folder gets no `cli` directory; `UninstallString` points straight at
  the running `ManticoreSetup.exe` (`"<exe>" --uninstall "<dir>"`) instead of a
  path that never existed; the `App Paths\Manticore.exe` key that uninstall
  removed is now written on install (a failure there does not abort the install).
* **A shortcut or registry failure no longer fails the install**: writing the
  Start Menu shortcut (All Users), the `Uninstall` key (HKLM) and the Run key
  used to throw out of `InstallAsync` and return `success=false` after every
  file had been copied. Each is now guarded and logged
  (`could not create start menu shortcut: …`), and the install finishes
  successfully.
* **CLI `--report` without a value** prints
  `usage: manticore scan <path> [--report <file.json>]  (missing report file path after --report)`
  and exits 1 instead of naming the report file after the switch itself; a
  switch immediately after `--report` is rejected the same way.
* **Performance**: Aho-Corasick lazy DFA and visit budget, cached `ProductVersion`,
  single-pass argument parsing, `[ThreadStatic]` buffers, `ArrayPool<byte>`,
  frozen WPF brushes and a content-signature check before rebuilding the visual
  tree (see `OPTIMIZATION-NOTES.md`, sections 1–34).
* **Tests**: two new test projects — `tests/Manticore.App.Tests` (8) and
  `tests/Manticore.Setup.Tests` (13) — plus 30 performance/regression test files;
  the suite is now 575 tests, all green (`dotnet build -c Release`: 0 warnings).

## 2.31.0 — Repaired dead feeds

* **Replaced sources that stopped answering**: `database.clamav.net` (HTTP 403
  from datacentres), `talosintelligence.com/documents/ip-blacklist` (HTTP 403,
  WAF) and `urlhaus.abuse.ch/downloads/hostfile/` (HTTP 410 Gone) are gone.
* **New sources**: IPsum levels 2/3/4 (aggregated threat intelligence),
  OSINT.digitalside.it latest IPs and domains, and the official
  `Cisco-Talos/IOCs` repository (STIX + text, parsed by the new
  `OpenThreatImporter.TalosIocTarGz`).
* **Result on a live run**: 35/45 feeds answered and the database grew from
  94,965 to 101,716 signatures.
* **Installer**: the MSI is now built in CI by `.github/workflows/package.yml`
  (tag `v2.31.0` → `Manticore-2.31.0-win64.msi` and
  `Manticore-Setup-2.31.0-win64.zip` attached to the release).

## 2.30.0 — Feed updates that actually finish

* **A slow feed no longer cancels the whole update**: `ThreatFeedUpdater` caught
  every feed error except `TaskCanceledException`, so when `HttpClient.Timeout`
  (30 s) fired on one slow host the exception escaped `UpdateAsync`, the caller
  saw `FeedResult == null`, and the app reported "public feeds unavailable"
  while the database stayed at the signed 381 entries. Per-feed timeouts are now
  a failed source like any other, and the other feeds still import.
* **The database never shrinks**: a failed feed run no longer rewrites
  `signatures.json`; and when the signed source offers the same base version
  with fewer entries than the feed-enriched database, the signed pack is merged
  into the local one instead of replacing it.
* **Version comparison ignores the `+feeds` suffix**: `2.21.0+feeds` is compared
  as `2.21.0`, so a signed pack of the same version is accepted (previously it
  looked older and every later signed update was rejected).
* **Honest counts**: the "added signatures" figure is the difference in the
  final database entries, not the momentary engine count.

## 2.29.0 — Smart firewall on every protection level

* **WFP + WinDivert on `normal`**: the smart firewall no longer waits for the
  `full` protection level. Windows Filtering Platform rules and WinDivert inline
  dropping are attempted on every level (`normal`/`silent`/`full`), and missing
  elevation or a missing driver is reported as a note, never as a failure.
* **`NetworkHardening` is always on**: TCP/IP stack hardening and packet
  filtering run on every level.
* **Automatic network containment uses the real layers first**: when a
  behavioural finding requests `BlockNetworkAddress`, `AdvancedProtectionHost`
  installs a WFP block rule and pushes the address into the WinDivert/packet
  filter policy before falling back to `SmartFirewall` (PowerShell, UAC prompt).
  `AdvancedProtectionHost.BlockAddress(addressOrCidr, out detail)` reports which
  layers actually applied the block.
* **Packet sensor exposes its policy**: `LivePacketSensor.Policy` lets the
  containment path add the blocked address to the running raw-socket sensor too.
* **`layers` diagnostics are explicit**: the command now states that WFP and
  WinDivert are enabled on every protection level, and for WinDivert it lists
  whether `WinDivert.dll` / `WinDivert64.sys` were found next to the app or in
  System32, so an unelevated or driver-less machine is easy to tell apart.

## 2.28.0 — Lean signature indexes and fair scanning

- **Compact hash keys.** `Sha256Map`/`Sha1Map`/`Md5Map`/`ImphashMap` are now backed by binary
  `Hash24` (24-byte) and `Hash12` (12-byte) keys instead of 64-character hex strings, and the
  string dictionaries are built only on demand as a compatibility view.
- **Index release.** `SignatureDatabase.ReleaseIndexes()` frees the pattern, rule and hash
  indexes; `EnsureIndexes()` rebuilds them lazily on the next scan, and `ReplaceDatabase`
  releases the previous database's indexes so both are never held in memory at once.
- **Compact database format.** `.mcd` files store a shared string table plus varint rows
  (gzip body for files over 64 KB); `LoadFromFile` detects the format automatically.
- **Fairness.** `Manticore.Core.Scheduling.ScanFairness` caps background scanning at 40% of the
  CPU (configurable 5–90%), yields briefly per file and per few tens of thousands of pattern
  hits, and bounds `ScanAsync` parallelism to the CPU share. It is wired into the scan engine,
  the real-time worker queue, the process hunt loop and the process monitor timer, so the
  window, the mouse and other applications stay responsive.
- **Leaner pattern index.** `MultiPatternIndex.NodeCount` reports the automaton size for
  memory accounting.

## 2.27.0 — Version-only release

`Directory.Build.props` now sets `2.27.0` (Version, VersionPrefix, AssemblyVersion, FileVersion) and the
installer scripts and CLI banner follow it, so the MSI, the payload zip and the setup package are
published as `2.27.0` assets. No detection, protection or UI behaviour changed in this release —
everything described under 2.26.0 (hardening, fair judgement, quiet background, bounded memory)
is included unchanged.

## 2.26.0 — Hardening, large-file scan and streaming quarantine

### Security

- **Pinned signing keys.** `SignatureUpdateService` now carries a built-in allowlist
  (`PinnedKeys`: `manticore-master-2026q4`, `manticore-master-2026q4v2`, `manticore-master-2026q4v3`,
  `manticore-release-2026q4`, `manticore-release-local`, `manticore-release-2027q1`,
  `manticore-license-2027q1`). A public key
  dropped into the data folder can no longer be used to
  sign an update: when a key id is pinned, the pinned key wins and the injected `.pub` is ignored.
- **Vendor licence key rotation.** The licence key id is now `manticore-license-2027q1`
  (public half in `data/keys/manticore-license-2027q1.pub`); the previous id
  `manticore-release-local` is retired and rejected with a "re-issue the license" message
  (`LicenseService.RetiredVendorKeyIds`). Licences issued with the old key must be re-issued.
- **Feed provenance.** Every entry imported from a threat feed is tagged with `Source`
  (feed id), `ImportedAt` (UTC) and `Untrusted = true`, so the UI and the CLI can show where a
  signature came from and policies can treat feed-only matches differently from shipped ones.
- **No PowerShell execution-policy bypass.** `SmartFirewall`, `WindowsHardeningService`,
  `NetworkDoctorService` and `VulnerabilityPostureAnalyzer` no longer pass
  `-ExecutionPolicy Bypass`; the host's own policy is honoured and a blocked script returns a
  clear error instead of silently bypassing an administrative control.
- **Firewall control goes through COM first.** `WindowsFirewallCom` talks to
  `HNetCfg.FwPolicy2` (`INetFwPolicy2`) directly — read profiles, enable/disable all profiles,
  list rules, add a rule, remove rules by name — with no child process and no UAC prompt, and it
  works from the SYSTEM service too. `SmartFirewall` tries COM and falls back to the PowerShell
  path only when COM is unavailable. `FirewallComTests` pins the `NET_FW_*` constants to the
  `netfw.h` values so a wrong direction or action can never silently no-op.
- **No encoded PowerShell either.** `SmartFirewall.RunDirect` writes the script to a temporary
  `run.ps1` in a folder whose ACL is restricted to the current user + SYSTEM and runs it with
  `-File`; `-EncodedCommand` is gone. A base64 command line is the same marker this product's
  own `ScriptDeobfuscator`/`StaticDeepAnalyzer` flag as hidden PowerShell, and enterprise EDR
  alerts on it. `SmartFirewallValidationTests.SmartFirewallSource_NeverUsesEncodedCommand`
  keeps it out of the code.
- **Data-folder ACL.** New `DataFolderAcl.Apply` (called at app start) sets a protected ACL on
  `%LOCALAPPDATA%\Manticore`: only SYSTEM, Administrators and the current user keep access.
- **Structured operational log.** New `Manticore.Core.Diagnostics.AppLog` with a sink wired to
  the app log, so swallowed exceptions in the realtime path are recorded instead of vanishing.
- **Policy normalisation fix.** `ProtectionLevelPolicy.Normalize` no longer echoes an unknown
  value; `Silent` and `Full` are preserved and anything else falls back to `Normal`.

### Performance and reliability

- **Files larger than the 128 MiB scan cap are no longer skipped blind.** `ManticoreEngine`
  maps the file with `MemoryMappedFile`, hashes it (SHA-256/SHA-1/MD5) without copying it into
  the heap, looks the hashes up in the database and then runs byte/text signatures over 4 MiB
  windows with 1 MiB overlap. A hit is reported as a `SignatureHash` threat; no hit still
  returns «not verified clean», never «clean».
- **Streaming quarantine (`MQC3`).** Files over 16 MiB are encrypted and restored in 1 MiB
  chunks (`ProtectPayloadStreaming` / `UnprotectPayloadStreamingToFile`) instead of being loaded
  whole into memory; the restore path verifies the SHA-256 of the decrypted temp file before
  moving it into place.
- **Scan pipeline without a shared lock.** `ScanAsync` now fans results into a single-reader
  channel instead of taking `lock (report)` inside `Parallel.ForEachAsync`, and the worker cap
  scales with the CPU count (up to 8) instead of a fixed 4.
- **x64 PE awareness.** `SandboxEmulator` reports `x64 PE: emulation not supported` explicitly
  (and `Is64BitPe` is public) instead of silently claiming a 64-bit sample is clean.

### New in 2.26.0 — CLI and automation

- **Machine-readable scan report.** `manticore scan <path> --report out.json` writes a
  `manticore.scan-report/1` document (mode, timestamps, files scanned/skipped, and one entry per
  threat with name, severity, detection type, path, SHA-256 and details) so scans can be fed into
  dashboards or CI instead of being scraped from console output.
- **Deep single-file check in the UI.** The Scans page now has a *deep check* row: pick a file and the
  app runs the loaded YARA rules against its content, shows the SHA-256, and — only when
  `MANTICORE_VT_API_KEY` is set — looks the hash up on VirusTotal (hash only, never the file) and
  lists the vendor verdicts. Nothing is quarantined from this path; it is a read-only report.
- **Manticore cloud reputation (`ManticoreCloudEngine`).** A first-party hash-lookup engine with its
  own contract (`manticore.cloud.lookup/1`): `GET {base}/v1/lookup/{sha256}` with a bearer key, a
  6-hour cache, a 64 KB response cap, 404 = unknown (not an error) and `Retry-After` honoured on 429.
  Enabled by `MANTICORE_CLOUD_API_KEY` (base URL overridable with `MANTICORE_CLOUD_URL`); only the
  SHA-256 leaves the machine — never content, file name or path. It plugs into the same
  `MultiEngineConsensus` as the local engine and VirusTotal, and the UI deep check shows its verdict
  next to the VirusTotal one. Settings also carry `CloudLookupEnabled` / `CloudLookupUrl` (the key
  itself is never written to the settings file).
- **Cloud false-positive/negative reporting (`POST /v1/report`).** `ManticoreCloudEngine.ReportAsync`
  sends `manticore.cloud.report/1` with the hash, a kind (`false_positive`, `false_negative`,
  `suspicious`), an optional threat name and a note capped at 512 characters — no content, file name
  or path. The server answers 202 (queued for review); a successful report drops the cached verdict
  for that hash so the next lookup is fresh.
- **Signature pack stays at 2.21.0 (381 entries) on purpose.** `data/manifest.json` is ECDSA-signed
  with the private key for `manticore-release-2026q4`; that key is not stored in the repository, so a
  rebuilt manifest cannot be signed here and would be rejected by the pinned-key check. The manifest
  and database are consistent as shipped — verify with `manticore check-manifest`; re-sign only on a
  machine holding the private key: `manticore sign-manifest <private-key.pem> manticore-release-2026q4 data`.
- **ETW-driven process UI.** The PID radar and the firewall process list no longer wait for their
  timers to notice a spawn or an exit: `EtwEventKind.ProcessCreate/ProcessTerminate` from the kernel
  ETW session now nudge both (`PidRadarView.NotifyProcessChange`, `OnEtwProcessListChanged`), so a new
  process appears within a quarter second. The radar keeps a 4 s tick for CPU/memory sampling
  (2.5 s before this release), and the 8 s firewall tick is a no-op unless the firewall page is open. `PidRadarView` was also split into
  `PidRadarView.cs` (snapshot/render) and `PidRadarView.Layout.cs` (dial, layout, theme).
- **Every UI handler is crash-proof.** The remaining `async void` handlers (settings scan-now,
  process block, posture assess, Windows hardening, network doctor scan/repair, update check,
  deep check, About copy) now go through `RunHandlerAsync`, so a thrown exception is logged instead
  of taking the window down. Only `RunHandlerAsync` itself stays `async void` — it is the boundary.
- **No more silent failures.** Every bare `catch (Exception) { }` in `src/` (App, Core, Firewall,
  Realtime, Setup, Cli) now records the exception through `AppLog.Swallow(source, ex)` instead of
  dropping it, so a failed firewall rule, ETW session or watcher leaves a line in the log.
  `MainWindow`'s async UI handlers also run through `RunHandlerAsync`, which catches and logs a
  throwing handler rather than letting an `async void` exception take the window down.
- **`MainWindow` split into partial files.** The 2032-line `MainWindow.xaml.cs` now keeps only the
  shell/protection/dashboard code; performance, quarantine, firewall, updates and state/formatting
  live in `MainWindow.Performance.cs`, `.Quarantine.cs`, `.Firewall.cs`, `.Updates.cs` and
  `.StateFormatting.cs` — same class, same behavior, far easier to review.
- **`manticore check-manifest`.** Verifies that the shipped `data/manifest.json` still matches
  `data/signatures.json`: database SHA-256, entry count, version, and the ECDSA signature against a
  pinned key. Exits 0 when consistent, 1 otherwise — handy as a release gate before publishing a
  signature pack (and it proves a manifest cannot be re-signed without the private key).
- **Scheduled scan in Task Scheduler.** New `ScheduledScanTask` (Core) builds and applies a
  `schtasks` task named `Manticore\ManticoreScheduledScan` running `manticore scan <path> --quick|--full`
  daily, so the self-scan still happens when the app is closed. Driven from the CLI:
  `manticore schedule on <path> [--interval <hours>] [--full]` / `manticore schedule off`.
  The command builder is a pure function and is covered by `ScheduledScanTaskTests`.

### Engineering

- **CI and release workflows.** `.github/workflows/ci.yml` builds and runs the test suite on
  every push/PR (plus an informational Windows layer probe); `release.yml` publishes the
  win-x64 payload, builds the MSI with WiX v3 (`candle.exe`/`light.exe`), assembles the
  `Manticore-Setup-<version>-win64` package, zips both, signs when `SIGNING_CERT_PFX` is
  configured and attaches all three assets (`Manticore-<version>-win64.msi`,
  `Manticore-<version>-win64.zip`, `Manticore-Setup-<version>-win64.zip`) to the GitHub
  release for `v*` tags.
- **Single source of truth for the version.** `Directory.Build.props` sets `2.26.0` for every
  project; `installer/build-msi.sh` and the About/Main/Setup/CLI strings were synced to match.
- **License and ignore rules.** Added `LICENSE` (MIT) and a `.gitignore` that keeps compiled
  `dist/` payloads and installers out of git history. The 681 previously committed files under
  `dist/Manticore-win64/` (~248 MB) were removed from the tree in the same release, together
  with the third-party brand images under `public/brand/` and the unused `Kablammo.ttf` font;
  the compiled payload now ships only as a release asset.

## 2.26.0 — Fair judgement, quiet background and bounded memory

The release after the 2.26.0 hardening pack: the same version number, a lighter and
fairer build. Nothing here changes what a definite detection means — only how much the
app asks of the machine and how quickly a heuristic turns into a verdict.

### Fair judgement — a single hint is not a verdict

- **Heuristic detections no longer quarantine on their own.** Real-time quarantine now
  requires a definite detection (signature/rule) or a *critical* heuristic; a High heuristic
  is reported, not acted on. Installed applications (Realtek DLLs, uninstallers, .NET
  executables with a writable+exec section) stop disappearing into quarantine.
- **Process suspicion (`ProcessSuspicion`).** A user-writable path is a hint (10 points, not
  35) and only climbs when the process also burns CPU; `.js`/`.vbs` are no longer "unusual"
  extensions (only `.scr/.pif/.hta/.cpl`), and a spoofed system name needs both the name and a
  user-writable path. The radar only shows a process at `SuspiciousThreshold = 30`.
- **Keylogger (`PeKeylogger`).** A real hook API (`SetWindowsHookEx`, `RegisterRawInputDevices`,
  `SetWinEventHook`) plus a second hook and an exfiltration call are required; `socket`/
  `connect`/`WSAStartup` are no longer exfiltration evidence.
- **PE imports (`PeAnalyzer`).** `IsDebuggerPresent+LoadLibraryA+GetProcAddress` only counts with
  another reason; the "keystroke capture" and "mass file encryption" sets now require their full
  combination instead of one convenient API.
- **Classifier and deep analysis.** `IsMalicious` 0.75 → 0.85, `IsSuspicious` 0.45 → 0.60;
  writable+exec, overlay, section count and entropy all weigh less, and overlay/section
  thresholds moved to 256 KiB / 16 sections. `StaticDeepAnalyzer` severity thresholds moved to
  75/55/30 and its entropy weight from 15 to 8.
- **Scripts, worms, shortcuts, phishing.** A single benign marker (`FromBase64String`,
  `WScript.Shell`) no longer makes a script malicious — a marker revealed after deobfuscation
  does. A worm needs two markers, or a complete embedded PE on its own. A `.lnk` is judged by its
  target, not by every string in the file. `Phishing.Heuristic` is a Medium finding and the
  official domains that were missing (Steam, Discord, Spotify, Amazon, PayPal, Microsoft 365,
  Google, Apple, Meta CDNs) are recognised.

### Quiet background — less polling, same coverage

- Performance panel sampled every 5 s (was 2 s); the threat centre is rebuilt only while the
  window is visible and not minimized.
- The raw-socket packet sensor and the PID radar stop while the window is hidden to the tray or
  minimized, and resume on show; the TCP connection behaviour monitor polls every 15 s (was 5 s).
- Keylogger hook sweep every 15 min (was 5), firewall process table every 8 s (was 4) with a
  5-minute image-path cache, self-scan schedule polled once a minute (was 20 s).
- ETW runs at Informational level; `Kernel-File` and `TcpSend`/`TcpReceive` events are dropped in
  the decoder; DNS activity is logged at most once per 5 s; `%TEMP%` is out of the real-time
  scope; real-time scanning only queues executable/script/archive extensions with a 512-entry
  queue cap and a 2-second per-path dedup.
- Kernel/network layers: the packet-filter table is swept every 500 ms, WinDivert inspection is
  throttled to 10/s, the minifilter no longer subscribes to `IRP_MJ_WRITE` and waits 250 ms, and
  the TLS header scan is a single O(n) pass.

### Bounded memory — every cache and table has a ceiling

- Process path cache 512 entries; radar path/parent caches 1024; radar `_warned` set pruned above
  2048; the quarantined path list is cached for one second instead of re-reading `index.json`
  on every radar tick.
- The process monitor rebuilds its CPU/path caches each sweep so dead PIDs do not accumulate.
- `ThreatManager` caps incidents at 1000 and drops the 200 oldest closed ones; the network
  monitor drops stale active-connection keys when a sweep finds none.
- `StatefulPacketFilter` bounds its connection table (4096) and its per-source tables (2048), so
  a SYN flood cannot grow the process without limit.

## 2.25.0 — Light theme for the app and the setup UI

- **Light theme in the app.** Settings → «تم روشن رابط کاربری» switches the whole window to a
  light palette at runtime (no restart). The choice is stored as `LightTheme` in
  `%LOCALAPPDATA%\Manticore\settings.json`. `ThemeManager` rewrites the brush resources of
  `Application.Current.Resources` and every style/control now uses `DynamicResource`, so the
  dashboard, quarantine, firewall, settings, the About window and the process radar all follow
  the theme (the radar repaints its rings and ticker through `PidRadarView.ApplyTheme`).
- **Light theme in the setup wizard.** Two chips — تیره / روشن — next to the language chips in
  `InstallWindow` and `UninstallWindow`; `SetupTheme` swaps the setup brushes at runtime and the
  wizard's `App.xaml` uses `DynamicResource` throughout.
- **The setup theme is remembered.** `%LOCALAPPDATA%\Manticore\setup-theme.txt` (`light` or
  `dark`) is written when the «حفظ زبان انتخاب‌شده» checkbox is on, so the next run of
  `ManticoreSetup.exe` (install or `--uninstall`) opens in the same theme. `--theme=light` /
  `--theme=dark` overrides it and is passed on when the wizard relaunches itself elevated.
- **The wizard hands its theme to the app.** After a successful install, `InstallerEngine`
  writes only the `LightTheme` key into `%LOCALAPPDATA%\Manticore\settings.json` (the rest of
  the user's settings are kept), so a fresh install of the app starts in the theme chosen in the
  wizard. `--settings-file=<path>` exists for testing with a scratch settings file.
- **Package:** `Manticore-Setup-2.25.0-win64.zip` — `ManticoreSetup.exe` next to `payload\`.

## 2.24.0 — Setup wizard, Web Doctor and a UI freeze fix

### Setup wizard (`ManticoreSetup.exe`) and a real Control Panel uninstaller

- **A setup UI of its own.** `ManticoreSetup.exe` (project `src/Manticore.Setup`) is a WPF
  wizard: choose the installation folder, tick what to install (command line tool, desktop
  shortcut, start with Windows, launch after install), then watch the copy with a progress bar.
  It requests elevation itself (UAC) when it is not running as administrator.
- **Registered in Control Panel → Programs and Features** under *Manticore Security Suite*
  (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Manticore`: DisplayName,
  DisplayVersion, Publisher, DisplayIcon, InstallLocation, EstimatedSize, UninstallString).
  Removing it runs the same UI in uninstall mode — or from a terminal:
  `ManticoreSetup.exe --uninstall "C:\Program Files\Manticore" [--remove-data]` — and removes
  the shortcuts, the registry keys and the program folder, optionally the user data
  (quarantine, settings, signature database).
- **The MSI ships the uninstaller too.** `ARPUNINSTALLER` points at
  `[INSTALLDIR]ManticoreSetup.exe`, so an MSI install also gets the wizard for its removal.
- **Package:** `Manticore-Setup-2.24.0-win64.zip` — `ManticoreSetup.exe` next to `payload\`
  (the app tree that gets copied). Built by `installer/make-setup-package.py`.

## 2.24.0 — Web Doctor + UI freeze fix

- **UI freeze fixed.** Opening Quarantine, or clicking anywhere in the window, could make the whole
  UI stop responding. Cause: the process radar (`PidRadarView`) built a `QuarantineManager` — which
  reads and parses `index.json` from disk — once *per process per one-second tick*, on the UI
  thread. The quarantined paths are now loaded once per tick inside `Task.Run` and compared from
  memory (`volatile string[] _quarantinedPaths`).
- **Process list read only when it is shown.** The firewall page's process list (module paths, CPU
  time, working set for every process) was collected at startup and on every 4-second tick; it is
  now collected only when the firewall page is actually open, and no longer at startup while the
  dashboard is on screen.

## 2.24.0 — Web Doctor: one-click network repair, in the app and in the CLI

- **Web Doctor page.** A new sidebar page (and `manticore netdoctor`) diagnoses and repairs what a
  program — malware, a VPN client, a third-party firewall — leaves behind on the network stack:
  hijacked or empty DNS, a system proxy / PAC left enabled, an outbound **Block** firewall policy
  (kill switch), a missing default route, a rewritten `hosts` file, and no internet at all.
- **One click to repair.** *Diagnose network* lists the findings; *Automatic repair (one click)* runs
  each repair step separately, reports `Done`/`Failed` per step, and re-checks the connection. A
  failing step never stops the others.
- **Built on `netsh` / `ipconfig` / `reg` / `ping`, not on the `NetTCPIP`/`NetSecurity` cmdlets.**
  Those cmdlets fail with `Invalid namespace` on a machine whose WMI/network stack is the thing that
  is broken — the exact case this tool exists for. `netsh` output is also locale-independent.
- **No false alarms from normal setups.** The Loopback adapter has no DNS and is never reported;
  a DNS server on the LAN gateway address (`192.168.x.1`, `10.x.x.1`, what DHCP hands out) is normal
  and is not "hijacked" — only loopback/link-local resolvers (`127.0.0.1`, `0.0.0.0`, `169.254.x.x`)
  are.
- **Honest step results.** Deleting a registry value that is not there is a `reg` error but the job is
  done; `netsh winsock reset` sometimes exits non-zero while only asking for a restart. Both are
  treated as success (and the Winsock step is labelled as needing a restart).
- **CLI:** `manticore netdoctor check | fix | run` — exit code `0` healthy, `2` problems found.
- **Tests:** `NetworkDoctorTests` (22 tests) parses real `netsh` output and runs the repair steps
  through an injected runner, so no test touches the real network. Full suite: 382 tests pass.

### `manticore netdoctor`

```bash
manticore netdoctor check   # diagnose only  (exit 0 = healthy, 2 = problems found)
manticore netdoctor fix     # run every repair step, then re-check the connection
manticore netdoctor run     # diagnose + repair + summary
```

| Step | Command |
| --- | --- |
| DNS of every adapter back to automatic | `netsh interface ipv4 set dnsservers <adapter> source=dhcp` |
| Remove system proxy and PAC | `reg add ProxyEnable=0`, `reg delete ProxyServer` / `AutoConfigURL` |
| Firewall outbound policy back to Allow | `netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound` |
| Winsock and TCP/IP stack | `netsh winsock reset`, `netsh int ip reset` |
| Missing default route | `ipconfig /renew` |
| `hosts` file | rewritten to the default |
| DNS cache | `ipconfig /flushdns` |

Run it from an elevated console — the firewall, Winsock and `hosts` steps need administrator rights.

## 2.23.0 — process radar honours quarantine, exclusions enforced everywhere

- **Process radar and quarantine now agree.** `PidRadarView` receives the same exclusion list as the engine (`SetExclusions`, refreshed whenever the user adds, removes or resets exclusions). A process whose image path is excluded is drawn dim, is never scored as suspicious and never raises a "suspicious process" activity, so an allow-listed VPN/proxy no longer looks like a threat. A process whose path is in quarantine gets a tooltip line saying so.
- **Exclusions stop quarantine at every call site**, not only in scanning: real-time protector (canary path and normal detections), removable/USB scanner, EDR auto-response (`ThreatResponseExecutor.QuarantineVerified` refuses an excluded target and reports why), the bulk scan's `ThreatAction.Quarantine` step, the real-time file hunt in the window, and the CLI `--engines --quarantine` path.
- **Quarantine list scrolls.** `QuarantineList` (and the other `DarkList` lists) request a visible vertical scrollbar with virtualization enabled, so a long quarantine is navigable with the wheel or the bar.

## 2.22.0 — quarantine bulk restore and per-row selection

- **Restore all with one click.** The quarantine page has a **Restore all** button that restores every quarantined item to its original path and removes it from the list. `QuarantineManager.RestoreAll()` does the work item by item so one corrupt or missing payload never blocks the rest; each result is reported (`QuarantineRestoreResult`).
- **Restore by folder.** A path box plus **Restore folder** restores only items whose original path is inside that folder (or a subfolder). Path comparison is case-insensitive and respects folder boundaries, so `C:\Data` never matches `C:\Data2`. Typing a full path also filters the list.
- **Tick items with the mouse.** Every row in the quarantine list has a checkbox; a selection bar above the list offers **Select all / Clear all ticks**, a live counter, **Restore selected** and **Delete selected**. Ticks survive list rebuilds and are cleared when an item is restored or deleted.
- **Restore is now idempotent.** If a file already exists at the destination with the same content, restore succeeds instead of failing; if the destination has different content it is left untouched and the error is reported.
- **CLI:** `manticore quarantine restore-all` and `manticore quarantine restore-folder <folder>`.
- **Tests:** `QuarantineBulkRestoreTests` (10 tests) covers restore-all, folder matching and boundaries, empty/invalid paths, a broken item not blocking the rest, and the destination-exists cases. Full suite: 360 tests pass.

## 2.21.0 — bigger signature database: live abuse.ch archives, ClamAV, local memory

The shipped database is still the signed 2.15.0 pack (381 entries); this release makes the
updater able to grow it by tens of thousands of entries per run from feeds that actually answer.

- **abuse.ch retired its CSV exports.** `bazaar.abuse.ch/export/csv/recent/`,
  `threatfox.abuse.ch/export/csv/recent/` and `urlhaus.abuse.ch/downloads/csv_recent/` now answer
  **HTTP 410 Gone**. `ThreatFeedSources` no longer points at them: MalwareBazaar is read from
  `https://datalake.abuse.ch/malware-bazaar/hourly/` (a ZIP archive whose member names are the
  SHA-256 of each sample — `OpenThreatImporter.MalwareBazaarZip` reads the central directory, so
  it never extracts the malware), and ThreatFox from the new authenticated export
  `https://threatfox-api.abuse.ch/v2/files/exports/<AUTH-KEY>/full.csv.zip`
  (`MANTICORE_ABUSECH_AUTH_KEY`). Both hosts are in `UpdatePolicy.AllowedHosts`.
- **ClamAV `daily.cvd`** was already wired (`.hdb/.mdb/.ndb`, hash + byte-pattern rules) and now
  runs alongside the new archives: one download adds up to 80 000 entries.
- **SHA-1 is now part of duplicate detection** in `SignatureDatabase.Merge`, and the
  MalwareBazaar CSV importer reads the `sha1_hash` column (ThreatFox already did). Feeds that
  only publish SHA-1 no longer fill the database with duplicate rows.
- **Quarantine memory**: every sample that gets quarantined contributes a local signature —
  `QuarantineManager` now records MD5 and SHA-1 next to SHA-256, and
  `ManticoreEngine.RememberQuarantined` adds the hashes to the live database
  (`QuarantineSignatureMemory`), so the same file is blocked on sight next time.
- **`UpdatePolicy.MaxDatabaseBytes` 32 MB → 64 MB** so a 200 000-entry pack can be fetched.
- 350 tests pass (was 339), zero compiler warnings.

## 2.20.0 — update sources, real-time hunting, self-recovery, firewall control

- **Update from several sources.** `SignatureUpdateSources.WithFallbacks` now takes the user's
  `ExtraUpdateSources` (new setting) and the `MANTICORE_UPDATE_MIRRORS` environment variable
  (comma-separated) before the built-in mirrors, deduplicated and order-preserving; the result
  message says which host answered when the first source failed. A source offering an *older*
  database than the installed one (e.g. `v2.15.0` against `v2.19.0`) is reported as a stale
  source instead of a successful update — that is why the update screen kept showing 2.15.0.
  The stale version label `Manticore 2.15.0 · Windows` in the sidebar is fixed too.
- **Real-time hunting.** Besides the file-system watchers, a 15-second hunt scans the image of
  every newly-seen process (`HuntRunningProcesses` → `HuntFile`) and ETW `ProcessCreate` events
  go through the same path; duplicates are collapsed in a 2-second window and high-severity
  findings are quarantined.
- **Self-recovery.** `RealTimeProtector.EnsureWatchersAlive` re-arms watchers that died from a
  buffer overflow or a lost handle (they used to stay silent for the rest of the session), and a
  30-second watchdog in `MainWindow` calls it. `LastFileActivityUtc`, `WatcherCount`,
  `WatchFailures` and `WatchRestarts` expose health. A corrupt `signatures.json` now falls back
  to its `.bak` before giving up, and a corrupt `settings.json` falls back to defaults.
- **UI no longer freezes.** `RefreshProcessMonitor` collects process data on a worker thread and
  only assigns the rows on the dispatcher, so opening the firewall page or its 4-second tick no
  longer blocks the window; the status line moved to the UI side of the hand-off.
- **Firewall control is testable and verified.** `SmartFirewall` routes every PowerShell call
  through an internal `PowerShellRunner` seam (`ForceWindowsForTests` for the platform check), and
  `FirewallControlTests` (8 tests) assert that enabling, blocking, unblocking and address blocks
  return success *only* on exit code 0, that a failed or throwing runner reports failure, and that
  status JSON is parsed into profiles and rules.
- 339 tests pass (was 317).

## 2.19.0 — hash IOCs, ETW process triage, elevation-aware probes

- **Threat-intel hashes are matched by value, not only by text search.** `ThreatIntelIndex.Match`
  now also checks the file's MD5 and SHA-1 against the feed index (`md5`/`sha1` kinds were stored
  but never looked up), and `sha1` is accepted as an indicator kind. Previously a feed hash of
  anything other than SHA-256 could only be found if the 32/40-hex string happened to appear in the
  file content itself. `ThreatIntelHashTests` covers MD5, SHA-1, SHA-256 and the no-match case.
- **ETW process creation is triaged immediately.** A `ProcessCreate` event with an absolute image
  path is scanned as soon as it is seen (`MainWindow.OnEtwProcessCreate`), respecting exclusions,
  so a dropper is caught before it finishes running instead of waiting for the file-system event.
  Short image names (`cmd.exe`) are not guessed at — they are not resolved to a path.
- **`manticore layers` no longer reports a failure when unelevated.** Without administrator rights
  the kernel/network probes print `[fail]`/`[hint]` as before, but the command now explains that
  elevation is needed and exits `0`; a non-zero exit is reserved for a real problem on an elevated
  console. `CliLayersExitTests` asserts the exit code and the message.
- **Installer preflight.** `installer/build-msi.sh` now checks for `python3`/`python`, `wixl` and the
  staged payload folder before starting, with the exact install/publish command in the error.
- **Code-signing guide** in `docs/code-signing.md` (commercial vs self-signed certificate, `signtool`
  commands for EXE/DLL/MSI, driver attestation signing, post-sign verification).
- **Threat-intel domain list is cached** by file timestamp, so startup and every update do not
  re-parse a multi-megabyte `threat-intel.json`.
- 317 tests pass (was 304).

## 2.18.0 — kernel/network layers, SHA-1 IOC support, feed-driven blocking

- **ETW layout guard.** `EtwSession` now asserts the native `EVENT_TRACE_LOGFILEW` size (456 bytes on x64) before calling `OpenTraceW`; a wrong struct layout used to make the ETW layer fail silently. New `EtwLayoutTests` pin the byte offsets of `EVENT_DESCRIPTOR`, `EVENT_HEADER`, `EVENT_TRACE_LOGFILEW` and `EVENT_RECORD`.
- **SHA-1 signatures.** `SignatureEntry.Sha1` is indexed (`Sha1Map`, `Sha1Count`) and consulted in `ManticoreEngine.Detect` after SHA-256 and before MD5 (computed only when the database has SHA-1 entries, so scans pay nothing when it does not). `ThreatFeedImporter.ThreatFox` now imports `sha1_hash` IOCs.
- **Feed-driven network blocking.** `FirewallPolicy.AddBlockedDomains` bulk-loads validated domains (cap 50 000) and `AdvancedProtectionHost` now feeds the threat-intel domains into both the WinDivert packet filter and the TLS inspection proxy — previously both were built with an empty policy, so no domain was ever blocked. `IntelBlockedDomains` can be updated at runtime and the running layers pick it up; `MainWindow` loads it from `threat-intel.json` on start and after every successful update.
- **ETW command-line helper.** `AdvancedProtectionHost.ExtractImageNameFromCommandLine` safely extracts the image name from a quoted or bare command line (used for Kernel-Process events).
- **Tests.** Suite grows to 304 tests (new `EtwLayoutTests`, `Sha1SignatureTests`, `BlockedDomainFeedTests`).
- **Version.** All projects, the CLI banner, the installer script and the About window report 2.18.0.

## 2.17.0 — process radar, UI and engine polish

- **Process radar scoring.** `PidRadarView` now reads each process's image path and parent PID (`NativeProcess.GetParentPid`, ntdll `NtQueryInformationProcess`, no WMI) and scores it with `ProcessSuspicion.Score`: user-writable paths (TEMP/AppData/Downloads/Desktop), system-name spoofing from a non-system path, high CPU with no readable image path, unknown parent with high CPU, and `.scr`/`.pif`/`.hta`/`.cpl`/`.js`/`.vbs` images. Suspicious processes are painted red/amber on the dial, get a ticker line with the reason, and are counted in a new **Suspicious** stat.
- **Process monitor (Firewall page).** Rows now show CPU% (delta between refreshes, baseline dictionary trimmed to live PIDs), a suspicion badge with a tooltip reason, and sort suspicious-first then by memory; the status line reports how many are suspicious. Window grows from 30 to 40 rows.
- **UI.** Added `EmptyStringToCollapsedConverter` (App.xaml `TextToVisibility`) so the suspicion badge only renders when there is a score; radar legend and an explanatory note on the score were added.
- **Radar → activity feed.** `PidRadarView.SuspiciousObserved` now feeds the dashboard activity list, so a newly flagged process shows up in «فعالیت‌های اخیر» even when the user is not looking at the radar.
- **Process monitor safety.** A re-entrancy guard skips a refresh tick while the previous one is still running, so a slow WMI-free process walk can never stack up on the UI thread.
- **System CPU meter.** The dashboard performance card gained a system-wide CPU row, read from `GetSystemTimes` (`SystemDiagnostics`, no PerformanceCounter and no WMI), next to the existing app-only CPU bar.
- **Radar sleeps off-screen.** `PidRadarView.SetSuspended` stops the 1 s process walk while another view is open (and on a non-dashboard view the timer just idles), so the radar costs no CPU when it is not visible.
- **Engine.** `ScanFile` opens files with a 64 KiB buffer and `FileOptions.SequentialScan` for fewer read syscalls on large files.
- **VirusTotal.** `VirusTotalEngine` now enforces a sliding 4-requests-per-minute window in addition to the 15 s interval, matching the free API quota instead of hammering it until HTTP 429.

## 2.16.0 — security hardening

This release is a hardening pass over the 2.15.0 code base. It changes defaults and enforcement, not the feature set:

- **Safe defaults.** `ProtectionMode` now defaults to `normal`, `EdrAutoResponseEnabled` and `TlsInspectionEnabled` default to `false`. On a fresh install nothing is terminated or quarantined without a user decision, and TLS is not intercepted until the user opts in. Existing settings files keep whatever the user already saved.
- **Exclusions are enforced.** Paths listed in Settings → Exclusions are applied in `ManticoreEngine` (file scan, directory scan and tree collection) and in `RealTimeProtector` (watcher queue). An excluded path is reported as `Skipped`, never as a threat and never as "clean".
- **EDR actually responds.** `EdrSelfDefense` is now constructed with a real `ThreatResponseExecutor`, and its automatic response respects `EdrAutoResponseEnabled` in addition to the protection level.
- **No wrong-process kills.** `ThreatResponseExecutor` verifies the image path of the process it is about to terminate, so a same-named innocent process is refused instead of killed (fail-closed when the path cannot be read).
- **Archive budget fixed.** The 64 MiB expansion budget is now charged correctly for zip/tar/gzip entries (`output.Length + read > budget`).
- **Faster rule/pattern matching.** `MultiPatternIndex` builds a dense 256-way transition table per node once, replacing the linear linked-list child walk with O(1) lookups during scans.
- **Robust YARA-lite parsing.** The `rule` keyword is located as a real keyword (outside strings, at a word boundary) instead of the first substring match, so a `rule` word inside `meta` no longer breaks parsing.
- **Skipped files are visible.** Scan summaries now state explicitly when files were skipped (over 128 MiB or unreadable) and log a warning instead of reporting a clean result.
- **Configurable update origin.** `MANTICORE_UPDATE_SOURCE` overrides the default signature-update mirror for self-hosted deployments; manifest signature and anti-downgrade checks are unchanged.

Tests: `tests/Manticore.Tests/HardeningUpgradeTests.cs` covers the safe defaults, exclusion enforcement, archive budget and YARA-lite header parsing.
