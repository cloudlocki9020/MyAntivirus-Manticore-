# Manticore Technical Assessment — Version 2.34.0

**Security hardening, green CI on Linux and Windows, and the nightly feed workflow**
December 2026 · version 2.34.0 · 776 green tests in `Manticore.Tests` · 3 green CI jobs

---

## 1) Executive summary

Version 2.34.0 is a hardening release: the signature trust paths, exclusion
validation, settings integrity, the installer and the binary updater were hardened,
and CI went from red to three green jobs. The nightly feed workflow
(`nightly-feed.yml`) now runs end to end after two bug fixes.

| Metric | Value |
|---|---|
| Version | 2.34.0 |
| Tests (CI) | 776 in `Manticore.Tests` plus `App.Tests`/`Setup.Tests` in the Windows job |
| CI jobs | `build-test` · `windows-layers` · `windows-test` — all green |
| Packages | `Manticore-2.34.0-win64.msi` (8.5 MB) · `Manticore-2.34.0-win64.zip` (8.8 MB) · `Manticore-Setup-2.34.0-win64.zip` (77.5 MB) |
| Package check | `tools/check-setup-package.ps1` → `PACKAGE OK` |
| Tag / release | `v2.34.0` |

---

## 2) What changed in this version

* **Signature verification without an environment fallback**: the public key comes
  only from `SignatureUpdateService.PinnedKeys`; the `MANTICORE_SIGNING_PUBKEY` path
  was removed.
* **Database verified on disk before acceptance** (`VerifyDatabaseOnDisk`) and
  `signatures.mcd` takes priority; the relative `"data"` candidate was removed.
* **GunZip cap** against compression bombs (`BoundedGunZip`).
* **Minifilter boundary authentication**: a 32-byte cookie plus the
  `MANTICORE_FLAG_AUTHENTICATED` bit.
* **Exclusion validation** (`ExclusionPolicy`): rejects relative paths, drive roots,
  system/profile folders, `%VAR%`, 8.3 short names and symlinks; rejected entries go
  to `RejectedExclusions`.
* **Settings integrity** (`SettingsIntegrity`, HMAC-SHA256 envelope).
* **Licence bound to the device** (`DeviceIdentity`, `LicenseStatus.DeviceMismatch`).
* **Regex budget** at scan level (`RegexBudget`, 1500 ms default).
* **Binary update hardening** (`ProductUpdateInstaller`, offline Authenticode check
  via `WinVerifyTrust`, `RollbackToBackup`).
* **Installer**: `SHA256SUMS.txt` is verified before any copy
  (`InstallerEngine.VerifyPayloadIntegrity`).

---

## 3) CI fixes (section 9 of the patch report)

The CI repair took eight rounds:

1. **`-warnaserror` build errors**: blocking tests converted to `async` (analyzer rule xUnit1031)
   in `EngineAndQuarantineTests`, `HardeningUpgradeTests`,
   `IndexConcurrencyRegressionTests`, `CloudSignatureTests`, `TestCloudSignature`;
   `[SupportedOSPlatform("windows")]` for `AdminPathGuardTests`; `IDisposable` in
   `CveAndPhishingTests`.
2. **20 tests failing on Linux**: Windows path semantics in `ExclusionPolicy`,
   `StartupDfa.ForeignHostName`, `ScheduledScanTask`/`StartupRegistration` and
   `SignatureVerification.HasValidAuthenticode`.
3. **Roots and separators**: `IsDriveOrShareRoot` treats the POSIX root `/` as a
   root; the Windows drive root is derived from the path itself; `NormalizePath` keeps
   `\` for Windows-style paths on non-Windows, and `IsSameOrChild` works through
   `UnifySeparators`.
4. **Windows job**: `App.Tests`/`Setup.Tests` moved to the `windows-test` job because
   they need `Microsoft.WindowsDesktop.App` and aborted on the Linux runner.

Result: `build-test` with 776 tests, `windows-layers` and `windows-test` are all
green (run `52547992299` on commit `39d8e036`).

---

## 4) The nightly feed workflow (nightly-feed)

Two bugs were fixed so the workflow runs end to end:

1. **`signature database not found`** — a fresh CI checkout has no
   `data/signatures.json`, so `manticore update` failed immediately. It now starts
   from an empty database and warns (commit `9327cc24`).
2. **`selftest` tested the wrong database** — on a fresh runner
   `%LOCALAPPDATA%\Manticore\data` does not exist, so `FindDataDir` fell back to the
   empty folder next to the binary and reported `EICAR was NOT detected`. `selftest`
   now takes an optional data directory (`manticore selftest [data-dir]`) and the
   "Verify the shipped database" step passes `data` (commit `1b3c6b33`).

Result of run `52541521621`: all 11 steps **success** — public feeds 38/44 sources
and +34,471 signatures, manifest signing, `check-manifest`, `selftest`, and the
Commit step ("nothing changed", since the repository database already matched).

---

## 5) Release packages and checks

```
Manticore-2.34.0-win64.msi         8.5 MB
Manticore-2.34.0-win64.zip         8.8 MB
Manticore-Setup-2.34.0-win64.zip  77.5 MB
```

Checks:

* `tools/check-setup-package.ps1` → `PACKAGE OK` (app version 2.34.0, setup version
  2.34.0, 35-file manifest consistent, installed cli runs/selftest ok).
* `tools/build-msi.ps1 -Version 2.34.0` → MSI with `ProductVersion = 2.34.0`.
* Portable payload 79.5 MB with the full `threat-intel.json` (65 MB).
* The only warnings are "NotSigned" for `ManticoreSetup.exe` and `payload/Manticore.exe`.

Release: [`v2.34.0`](https://github.com/cloudlocki9020/MyAntivirus-Manticore-/releases/tag/v2.34.0)
with three refreshed assets (MSI, portable zip and WPF setup).

---

## 6) Summary

776 green tests in CI and three green jobs, a Release build with no errors, hardened
trust and install paths, a green nightly feed workflow, and installers rebuilt and
checked. Code signing (Authenticode) was not done: no Code Signing certificate and
no `SIGNING_CERT_PFX`/`SIGNING_CERT_PASSWORD` secrets are configured.
