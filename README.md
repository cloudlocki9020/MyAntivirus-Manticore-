# Manticore Security Suite

Manticore is a Windows security suite (WPF app + CLI) with a signature and behavior engine, real-time file protection, a stateful firewall with packet inspection, threat management, and signed threat-feed updates. The solution targets .NET 8 and builds on Linux for cross-compilation and tests, and runs on Windows x64.

## Layout

- `src/Manticore.Core` — detection engine: signature database, YaraLite rule matcher (text/hex/regex patterns, `pe.is_pe`/`pe.number_of_sections`/`pe.imports`, `at`/`in` offsets, magic/filesize, hash lookups), PE/document analyzers, script deobfuscation, CVE/phishing/worm/memory heuristics, quarantine, settings, threat management and behavioral anomaly engine.
- `src/Manticore.Realtime` — real-time protection (`FileSystemWatcher`), AMSI scanner, ETW session/decoder, kernel minifilter protocol, ransomware canary/behavior guard, network behavior monitor, automated response executor.
- `src/Manticore.Firewall` — stateful packet filter, deep packet inspector, WFP rule builder, WinDivert sensor, TLS ClientHello/proxy inspection, TCP/IP hardening and connection monitor.
- `src/Manticore.Update` — signed manifest verification (ECDSA P-256), threat-feed updater (43 public and vendor IOC sources), ClamAV/YARA/advisory importers, automatic update service.
- `native/minifilter/` — Windows kernel minifilter source (protocol, INF and user-mode client); built and signed separately with the WDK on Windows.
- `src/Manticore.App` — WPF UI (dashboard, scans, firewall, quarantine, updates, settings, about).
- `src/Manticore.Cli` — command-line scanner and administration tool.
- `data/` — shipped signature database (`signatures.json`), signed manifest (`manifest.json`) and public signing key (`keys/`).
- `design/index.html` — standalone web dashboard mockup (English/Persian, RTL).
- `installer/` — MSI build scripts (`build-msi.sh`, `gen-wxs.py`).
- `tests/Manticore.Tests` — xUnit suite (engine, rules, signatures, firewall, settings, hardening, threat feeds).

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
```

## Signature database

`data/signatures.json` holds entries with a text pattern, YARA-lite rule, SHA-256, MD5, imphash, fuzzy hash and/or `filesize` bounds. Rules support `ascii`/`nocase`/`wide` strings, hex patterns with `??` wildcards, regex patterns (`/re/i`, `s`, `nocase`, `wide`, `fullword`), `filesize`, `magic`, `pe.is_pe`, `pe.number_of_sections`, `$x at <offset>` and `$x in (<start>..<end>)`. Rules are evaluated highest severity and confidence first. The shipped database is signed in `data/manifest.json`; updates are verified against `data/keys/`.

Scan limits: 128 MiB per file, 3 nested archive levels, 32 MiB per archive entry, 64 MiB expansion budget. Rule and pattern matching use Aho-Corasick anchor indexes with no time/pattern cap; files above 64 MiB use on-the-fly case folding so nocase rules still match.

## Known limits

- Real-time protection runs in user mode (`FileSystemWatcher`) plus AMSI/ETW/WFP/WinDivert/TLS components where the Windows host provides them; the kernel minifilter is source-only and must be built and signed with the WDK before deployment.
- The Windows-only runtime layers (AMSI, ETW, WFP, WinDivert, TLS inspection, minifilter driver) are covered by unit tests on Linux but not live-tested against a running Windows host here.
- No Authenticode signing of the produced EXE/MSI and no self-update of the application binary.
- The shipped signature database has 381 entries (v2.15.0); detection coverage grows by importing the 43 configured public/vendor feeds, whose entries are merged into an unsigned `+feeds` database while signed base updates remain manifest-verified.
- The ML-style classifier is a deterministic weighted model over static PE features, and memory analysis is heuristic; neither is a trained corpus model or a live sandbox driver.
- Some proprietary vendors (Kaspersky, QuickHeal, BullGuard) publish no public signature/IOC feed; vendor feeds with explicit public repositories (ESET, SophosLabs, Bitdefender, Gen Digital, WithSecure, NortonLifeLock, Unit 42, Mandiant, Intezer) are configured.
- Document inspection decodes FlateDecode PDF streams; encrypted PDFs and other stream filters are not decrypted.

Documentation: `docs/Manticore-Technical-Assessment-2.15.0-FA.pdf` and `docs/Manticore-Vendor-Signature-Sources-FA.pdf`.
