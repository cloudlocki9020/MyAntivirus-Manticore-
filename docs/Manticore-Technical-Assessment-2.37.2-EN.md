# Manticore Technical Assessment — Version 2.37.2

**Real minifilter driver build in CI, version alignment and documentation fixes**
December 2026 · version 2.37.2 · four green jobs (`CI`, `Driver (WDK build)`, `Package (MSI)`, `Release`)

---

## 1) Executive summary

Version 2.37.2 finishes two things: it turns the `Driver (WDK build)` job that had
been red since 2.36.0 into a real `.sys` build, and it realigns the version
declared by the assembly/installer/checklist, which had been left at 2.37.0. No
behavioural change was made to the detection engine or the security layers.

| Metric | Value |
|---|---|
| Version | 2.37.2 |
| CI jobs | `CI` · `Driver (WDK build)` · `Package (MSI)` · `Release` — all green |
| Driver artifact | `minifilter-driver` (`.sys` + `.inf`) |
| Tag / release | `v2.37.2` with four assets |

---

## 2) What changed in this version

### Minifilter driver build (`.sys`)

The chain of errors keeping `Driver (WDK build)` red was closed one by one:

* **msbuild discovery**: the `windows-latest` runner no longer ships VS 2022
  (VS 18); discovery now uses
  `vswhere -latest -products * -requires Microsoft.Component.MSBuild`, then the
  known VS 2022 / 2026 / 17.0 roots, then `Get-Command msbuild.exe`.
* **WDK version**: the exact `WindowsTargetPlatformVersion` (`10.0.26100.0`) is
  passed, and `km\fltKernel.h` is checked after the WDK install.
* **DriverKit task**: the WDK ships task 17.0 while the targets ask for 18.0
  (`MSB4062`); `DriverKitTaskVersion=17.0` is passed and the 17.0 dll is copied
  to the 18.0 name on that runner.
* **Driver code**: `PMANTICORE_MESSAGE` is declared, `ManticoreUnload` now has the
  `NTSTATUS(FLT_FILTER_UNLOAD_FLAGS)` signature and the invalid timeout argument
  was removed from `ZwReadFile` (both were errors under `/WX`).
* **Linking `FltMgr.lib`**: `AdditionalDependencies`/`AdditionalLibraryDirectories`
  were ignored by the driver targets (`LNK2019` × 13); the library is now linked
  through the targets' `Library`/`LinkLibraryDependencies` item groups with the
  full path `Windows Kits\10\Lib\10.0.26100.0\km\x64\FltMgr.lib`.
* **Signing**: `EnableSigntask=false` and `SignMode=Off`, because EV/Attestation
  signing is not available in CI (`SIGNTASK: No file digest algorithm specified`).

The job is green and uploads the `.sys`/`.inf` as the `minifilter-driver`
artifact; no package installs the unsigned driver.

### Version alignment and documentation

* **Assembly and package version**: `Directory.Build.props`,
  `installer/Manticore.wxs` and `tools/check-setup-package.ps1` were still at
  2.37.0; the packages built from tag `v2.37.1` were named 2.37.1 but carried
  `ProductVersion` 2.37.0. All four places (with `docs/RELEASE-CHECKLIST-FA.md`)
  are now aligned on 2.37.2.
* **README references**: the 2.37.0 document is no longer labelled "current".
* **Manifest note**: the shipped `manifest.json` has no `ml_model_sha256` field;
  `manticore sign-manifest` writes it, but the current manifest was signed before
  that field existed and re-signing it needs the release private key. This is
  recorded in `CHANGELOG.md`.
  **Updated 2027-01-01:** the manifest was re-signed at `manifest_version` 3 with
  `manticore-release-2027q1`, so `ml_model_sha256` is now present *and* covered by
  the signature (`CanonicalPayload` gained it as a fifth field).

---

## 3) Known limits after this version

| Item | Status |
|---|---|
| Kernel minifilter | built in CI; signing needs an EV certificate + Attestation — environment-dependent |
| Windows-only layers | gated by `windows-layers` for AMSI/TLS/Firewall; ETW/WFP/minifilter need elevation or a signed driver |
| Authenticode signing | wired into `release.yml`; requires `SIGNING_CERT_PFX` / `SIGNING_CERT_PASSWORD` secrets |
| Signature database | 10,536 entries (v2.21.13), manifest signed; feeds merge into an unsigned `+feeds` database — **updated 2027-01-01: 10,546 entries (v2.21.14), re-signed with `manticore-release-2027q1`** |
| ML classifier | logistic regression over 12 PE features, 600 samples, accuracy 0.9917; small corpus model |
| Keyed feeds | 5 feeds skipped until `MANTICORE_ABUSECH_AUTH_KEY` / `MANTICORE_OTX_API_KEY` are set |
| PDF stream filters | FlateDecode, ASCIIHexDecode, ASCII85Decode, LZWDecode, RunLengthDecode decoded; CCITTFax/DCT/JBIG2/JPX are image data |

---

## 4) Verification

* `CI` — builds with `-warnaserror`, runs `Manticore.Tests` on Linux, the Windows
  test projects, and the `windows-layers` gate.
* `Driver (WDK build)` — x64 Release driver build with the WDK, asserts
  `native\minifilter\x64\Release\ManticoreMinifilter.sys` exists, then uploads the
  `minifilter-driver` artifact.
* `Package (MSI)` — builds the MSI and the setup packages.
* `Release` — publishes the release assets on the tag.

---

## 5) Tag / release

`v2.37.2` on `main` — `Manticore-2.37.2-win64.msi`,
`Manticore-v2.37.2-win64.zip`, `Manticore-Setup-2.37.2-win64.zip`,
`Manticore-Setup-v2.37.2-win64.zip`.
