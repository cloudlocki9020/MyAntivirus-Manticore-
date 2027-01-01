# Manticore Technical Assessment — 2.37.3

**Security hardening: COM-first firewall, real settings envelope key, one shared child-process runner**
January 2027 · version 2.37.3

---

## 1) Executive summary

2.37.3 changes no detection logic. It hardens three things:

1. **Firewall**: `WindowsFirewallCom` reads and writes firewall rules and profile
   state through COM (`INetFwPolicy2`/`INetFwRule`); PowerShell is only the
   fallback and `-EncodedCommand` was removed.
2. **Settings integrity envelope**: the key is no longer derived from the file
   path. A random 32-byte secret lives in `settings.key`, wrapped with DPAPI
   (current user) on Windows, and the envelope prefix is
   `manticore-settings-sig-v2:`.
3. **One shared child-process runner** (`ChildProcess`): concurrent pipe reads,
   a real timeout, process-tree kill and `ArgumentList` arguments.

| Item | Value |
|---|---|
| Version | 2.37.3 |
| New core files | `WindowsFirewallCom.cs`, `ChildProcess.cs` |
| New tests | `FirewallComTests`, `ChildProcessTests`, new `SeatLease`/`HardeningRound2`/`NetworkDoctor` tests |
| Verification | real build/test must be confirmed by the Windows CI (`dotnet` was not available here) |

---

## 2) Changes in this version

### Firewall: COM first, PowerShell as fallback

* `WindowsFirewallCom` (internal static) uses `Type.GetTypeFromProgID("HNetCfg.FwPolicy2")`
  and `InvokeMember`: no interop assembly, no `dynamic`, compatible with the
  `-r win-x64 --self-contained` publish without AOT/Trim.
* `SmartFirewall` tries COM first for `GetStatus`, `SetEnabled`, `BlockApplication`,
  `UnblockApplication`, `AddAddressBlock`, `AddRule`, `RemoveRule` and `ListRules`;
  when COM is unavailable it falls back to PowerShell. The `ComEnabledForTests`
  hook keeps the existing PowerShell tests off real COM on CI.
* The fallback script is written to `%TEMP%\manticore-fw-<guid>\run.ps1` with a
  restricted ACL, run with `-File` and deleted in `finally`.

### Settings integrity envelope (HMAC + DPAPI)

* The key is not derived from the file path any more. A random 32-byte secret in
  `settings.key` next to `settings.json` is wrapped with `CryptProtectData`
  (crypt32, current user) on Windows.
* Envelope prefix `manticore-settings-sig-v2:`; v1 envelopes are still accepted
  and upgraded on the next save. No envelope = legacy/hand-written file (valid);
  envelope present but key missing = tampering.
* Key creation uses `FileMode.CreateNew` so two racing instances do not overwrite
  each other's key.

### `ChildProcess`

* `ChildProcess.Run(fileName, arguments, timeout, standardInput, cancellationToken)`
  reads `stdout` and `stderr` concurrently (no deadlock), enforces a real timeout,
  kills the process tree on timeout/cancel and never throws.
* Migrated: `WindowsHardeningService`, `VulnerabilityPostureAnalyzer`,
  `NetworkDoctorService`, `ScheduledScanTask` (fixed the `WaitForExit`-after-
  `ReadToEnd` bug) and `SmartFirewall.RunDirect`.

### Web Doctor and licensing

* `NetworkDoctorService` reads the hosts file directly (no `cmd /c type`) and
  trims `\r`/BOM; `HostsReadOverride` for tests.
* `SeatLease.ReadVerified` reports a specific error (`LastReadError`) instead of a
  silent `null`; `manifest_version` 3 covers the ML model hash.

---

## 3) Verification status

* **Not verified**: the build and the test run were not executed here (`dotnet`
  and `git` were unavailable). The Windows CI must be green before this version
  is released.
