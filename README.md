# Manticore Security Suite

Manticore is a Windows security suite (WPF app + CLI) with a signature and behavior engine, real-time file protection, a stateful firewall with packet inspection, threat management, and signed threat-feed updates. The solution targets .NET 8 and builds on Linux for cross-compilation and tests, and runs on Windows x64.

## Layout

- `src/Manticore.Core` — detection engine: signature database, YaraLite rule matcher (text/hex patterns, `pe` module basics, `at`/`in` offsets, hash lookups), PE/document analyzers, quarantine, settings, threat management and behavioral anomaly engine.
- `src/Manticore.Realtime` — real-time protection (`FileSystemWatcher`), ransomware canary/behavior guard, network behavior monitor, automated response executor.
- `src/Manticore.Firewall` — stateful packet filter, deep packet inspector, live packet sensor, TCP/IP hardening and connection monitor.
- `src/Manticore.Update` — signed manifest verification (ECDSA P-256), threat-feed updater (27 public sources), ClamAV/YARA/advisory importers, automatic update service.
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

- Real-time protection is user-mode (`FileSystemWatcher`), not a kernel minifilter/AMSI/ETW.
- Firewall uses Windows Firewall rules (PowerShell) plus raw IPv4 sockets, not WFP/WinDivert/TLS inspection.
- No Authenticode signing of the produced EXE/MSI and no self-update of the application binary.
- The shipped signature database is text/hex/hash based and small; real detection quality depends on importing public feeds at update time.
