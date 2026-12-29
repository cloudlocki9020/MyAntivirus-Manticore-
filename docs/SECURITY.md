# Security policy — Manticore Security Suite

Applies to the Manticore Security Suite desktop app (WPF), the `manticore` CLI, the
setup package and the shipped signature database. Current version: **2.33.0**.

---

## 1) Reporting a vulnerability

Report privately, never in a public issue:

- **e-mail:** security@[your-domain] (replace with the project's real contact)
- **subject:** `Manticore security report — <short title>`
- **include:** affected version (`manticore --version`), component (engine, CLI,
  installer, updater, firewall, minifilter), reproduction steps, and impact.

What to expect:

| Stage | Target |
|---|---|
| Acknowledgement of the report | 3 working days |
| Triage (severity, affected versions, workaround) | 10 working days |
| Fix in a release, or a documented mitigation | 30 days for High/Critical, 90 days otherwise |
| Public credit (if you want it) | in the release notes, after the fix ships |

Please do not include personal data, malware samples outside a password-protected
archive, or private keys in the report. We will tell you if we need a sample.

**Coordinated disclosure:** we ask for 90 days before publishing details, or less
if a fix is released sooner. If a report is about a third-party feed we consume,
we will also notify that feed's maintainer.

---

## 2) Supported versions

| Version | Supported |
|---|---|
| 2.33.x | ✅ security fixes |
| ≤ 2.32.x | ⛔ upgrade to the current release |

---

## 3) Threat model

Manticore runs with the privileges of the user (or administrator, when the user
elevates it). The assets it protects are:

1. **Detection integrity** — the signature database, YARA rules, threat-intel index
   and the settings file must not be replaced by an attacker to silence detection.
2. **The user's files** — quarantine must not become a way to move or delete files
   on behalf of a third party.
3. **The install directory** — the binary update path must not let anyone replace
   `Manticore.exe` with their own copy.

Out of scope: a local administrator who can write to the install directory, debug
the process, or patch the binary (no user-mode security product defends against a
fully privileged attacker on the same machine); hardware/firmware attacks; and
vulnerabilities in the upstream public feeds themselves.

### Mitigations in place (2.33.0)

| Risk | Mitigation |
|---|---|
| Forged signature database | `manifest.json` is signed with ECDSA P-256 and verified against keys pinned in the binary (`SignatureUpdateService.PinnedKeys`); there is no environment-variable or data-folder fallback (`MANTICORE_SIGNING_PUBKEY` was removed). The database on disk is hashed and checked before it is accepted (`VerifyDatabaseOnDisk`). |
| Decompression bomb in a feed / database | `BoundedGunZip` caps real decompressed bytes (512 MB database, 256 MB index/KEV, 128 MB YARA archive, 50 000 entries). |
| Tampered `settings.json` (protection switched off, dangerous exclusions added) | `SettingsIntegrity` writes an HMAC-SHA256 envelope `settings.json.sig`; a mismatch falls back to safe defaults. |
| Dangerous exclusions | `ExclusionPolicy` rejects relative paths, drive roots, system/profile folders, `%VAR%`, 8.3 short names and symlinks into protected folders; rejected entries are reported in the UI. |
| Malicious licence file | `LicenseService` verifies the ECDSA signature, expiry and (optionally) the device fingerprint; a licence is only written to the default path after it verifies. |
| ReDoS from a feed rule | `RegexBudget` (1500 ms default per scan) bounds regex evaluation; catch-all regexes are rejected when a rule is parsed. |
| Signed update for another host / tampered package | Update hosts are allow-listed (`UpdatePolicy`); `ProductUpdateInstaller` caps size (2 GB / 100 000 entries), compression ratio (200), verifies Authenticode offline (`WinVerifyTrust`), sets an ACL on the backup folder and can `RollbackToBackup`. |
| Tampered setup package | `InstallerEngine.VerifyPayloadIntegrity` checks every payload file against `SHA256SUMS.txt` before copying; the installer refuses to install on a mismatch. |
| Minifilter port hijack | The port requires a 32-byte cookie and the `MANTICORE_FLAG_AUTHENTICATED` flag, and accepts a single client (`ManticoreMinifilter.c`, `MinifilterProtocol`, `MinifilterClient`). |
| Secrets left in memory after a scan | The AMSI buffer is zeroed in a `finally` block after every scan. |
| Unbounded feed downloads | `ReadTextBounded` caps the real byte count of every feed body. |

---

## 4) Guarantees (and what is not guaranteed)

- **No telemetry is sent by default.** The engine works offline; cloud lookups
  (VirusTotal, Manticore cloud) only happen when the user enables them and provides
  a key, and are rate-limited (VirusTotal: 4 requests/minute).
- **Quarantine is encrypted** and stored under the data folder; restoring requires
  the same machine/user context.
- **Nothing is uploaded automatically** when a threat is found.
- **Not guaranteed:** protection against a local administrator, kernel-mode
  attackers, or a compromised operating system. Authenticode signing of the
  released binaries requires a commercial certificate (see `docs/code-signing.md`);
  until it is applied, Windows SmartScreen may show "unknown publisher".
- The kernel minifilter is **optional**: it needs the WDK build and a Microsoft
  attestation signature; without it Manticore falls back to user-mode protection.

---

## 5) Hardening recommendations for operators

1. Install to `C:\Program Files\Manticore` (ACL-protected) rather than a user folder.
2. Keep `data\keys\` read-only for standard users.
3. Run `manticore check-manifest` after every signature update.
4. Use `manticore probe` in an elevated console to confirm ETW / WFP / minifilter
   status on the machine.
5. Verify the SHA-256 of the downloaded package against the release notes before
   installing.

---

## 6) Cryptography

| Purpose | Algorithm |
|---|---|
| Manifest / licence / release signature | ECDSA P-256 (SHA-256) |
| Settings envelope | HMAC-SHA256 |
| Package integrity | SHA-256 |
| Quarantine | AES-256-GCM with a per-install key (32-byte random seed in `.machine.key`, DPAPI-protected on Windows, SHA-256 derived) |
| Key pinning | public keys compiled into the binary (`PinnedKeys`, `VendorPublicKeyBase64`) |

Private keys never ship in the repository or in a package; the release key is a CI
secret (`SIGNING_KEY_PEM`) and the code-signing certificate is `SIGNING_CERT_PFX` /
`SIGNING_CERT_PASSWORD`.

---

## 7) Dependency and supply-chain policy

- NuGet and GitHub Actions dependencies are pinned; `dependabot.yml` runs weekly.
- Every `uses:` in `.github/workflows` is pinned to a 40-character commit SHA.
- CI builds with `-warnaserror`; nullable and unused warnings are not suppressed.
- Release artifacts are built by CI from a tagged commit; the tag, the manifest and
  `release.json` are all signed.

---

## 8) Contact

- Security reports: security@[your-domain]
- General support: support@[your-domain] (Pro/Enterprise customers: the channel in
  their contract, 24 h SLA)
- This document is reviewed with every minor release.
