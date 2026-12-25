# Manticore Technical Assessment — Version 2.33.0

**Automated installer, the compact `.mcd` database and 592 green tests**
December 2026 · version 2.33.0 · 592 tests green · 0 compile errors

---

## 1) Executive summary

Version 2.33.0 is a packaging release: the product version is now 2.33.0, the CLI
banner reads its number from `AssemblyVersion` instead of a hard-coded string, and
the release packages (MSI, portable zip and WPF setup) were built and checked.
Behaviour is the same as 2.32.0, plus a fix for the two CI tests that had failed.

| Metric | Value |
|---|---|
| Version | 2.33.0 |
| Tests (CI) | 592 (all green) |
| Release build | 0 errors |
| Packages | `Manticore-2.33.0-win64.msi` (68 MB) · `Manticore-2.33.0-win64.zip` (7.1 MB) · `Manticore-Setup-2.33.0-win64.zip` (78.8 MB) |
| Package check | `tools/check-setup-package.ps1` → `PACKAGE OK` |
| Tag / release | `v2.33.0` on commit `14076b1998` |

---

## 2) What changed in this version

* **Product version 2.33.0** in `Directory.Build.props` (AssemblyVersion/FileVersion too).
* **Dynamic CLI banner**: `manticore --version` reads the version from the assembly;
  the fixed string "engine 2.32.0" used to go stale on every bump.
* **`tools/check-setup-package.ps1`**: default package path and version check → 2.33.0.
* **README and OPTIMIZATION-NOTES**: the 2.33.0 section and section 45.

---

## 3) Fixing the two CI tests (section 44)

CI on `main` reported two failing `CompactStorageTests` after the push; both were
assumptions in the tests, not product code:

1. `CompactDb_ToBytes_IsStableAndGzipFlagged` expected the GZip flag for a 400-entry
   database, but the threshold is 64 KB and the body is smaller. An internal
   `CompactDb.GzipThresholdOverride` (tests only) was added so both paths are
   exercised: flag 0 for small data, and with a threshold of 1 the flag is set and
   `LoadFromBytes` round-trips.
2. `SignedUpdate_AcceptsCompactSignaturePack` used `https://update.example/`, which
   is not in the update policy allow-list; the test now builds its own
   `UpdatePolicy` and adds the host for that test only. The shipped allow-list is
   unchanged.

CI on commit `6eb6aa5f85`: `completed success` — 592/592 tests.

---

## 4) The compact signature database and `.mcd` (section 43)

* **`MCD3` format** for `signatures.json`: shared string table plus varint rows, with
  automatic GZip above 64 KB. On the repository's real data: 148,687 → 25,905 bytes
  (83% smaller).
* **`MCI1` format** for `threat-intel.json` (`ThreatIntelCodec`): columnar + varint
  + GZip. On the real intel file: 65,066,937 → 4,616,845 bytes (93% smaller).
* **Every load path** looks for `signatures.mcd` first, then `signatures.json`
  (`ResolveDatabaseFile`).
* **CLI command**: `manticore compact-db [data-dir] [--intel]`.
* **Two intel index bugs**: feed types `sha256_hash`/`md5_hash`/`sha1_hash` now land
  in the hash index (they were stored as domains), and `Match` checks hash hits for
  empty files too.

---

## 5) Protection layers and the trust policy (section 42)

* Two-argument `ProtectionLevelGate`, `SandboxEmulationEnabled`,
  `EdrSelfDefense.MemorySensorEnabled` and `MemorySnapshot` (2 MiB cap).
* The "advanced protection layers" card in `MainWindow.xaml` shows the status.
* **`Untrusted`/`Confidence` policy**: an untrusted signature with confidence below
  50 is downgraded one step (`UntrustedConfidencePolicyTests`).

---

## 6) Release packages and checks

```
Manticore-2.33.0-win64.msi        6.5 MB  (68 MB in the release)
Manticore-2.33.0-win64.zip        7.1 MB
Manticore-Setup-2.33.0-win64.zip 78.8 MB
```

Checks:

* `tools/check-setup-package.ps1` → `PACKAGE OK` (app version 2.33.0, setup version
  2.33.0, installed cli runs/selftest ok).
* `msiexec /a` on the MSI → `rc 0`, `Manticore.exe` version 2.33.0,
  `manticore --version` → "engine 2.33.0".
* `manticore selftest` in the extracted folder: `[ok] all self-test checks passed`.
* `manticore compact-db <data>`: 381 signatures 148,687 → 25,905 bytes (83%).
* `manticore scan Manticore.exe`: no threats.

Release: [`v2.33.0`](https://github.com/cloudlocki9020/MyAntivirus-Manticore-/releases/tag/v2.33.0)
with four assets (MSI, portable zip, WPF setup and the `v`-prefixed workflow build).

---

## 7) Summary

592 green tests in CI, a Release build with no errors, compact `.mcd`/`MCI1` formats
for the signature database and threat intel, installers built and checked, and
release `v2.33.0` published. Code signing (Authenticode) was not done: no Code
Signing certificate and no `SIGNING_CERT_PFX`/`SIGNING_CERT_PASSWORD` secrets are
configured.
