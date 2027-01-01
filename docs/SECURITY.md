# Security policy — Manticore Security Suite

Applies to the Manticore Security Suite desktop app (WPF), the `manticore` CLI, the
setup package and the shipped signature database. Current version: **2.37.3**.

---

## 1) Reporting a vulnerability

Report privately, never in a public issue:

- **e-mail:** security@manticore.security (see the root `SECURITY.md`; replace with the project's real contact before the first public release)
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
| 2.37.x | ✅ security fixes |
| ≤ 2.36.x | ⛔ upgrade to the current release |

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

### Mitigations in place (2.37.3)

| Risk | Mitigation |
|---|---|
| Forged signature database | `manifest.json` is signed with ECDSA P-256 and verified against keys pinned in the binary (`SignatureUpdateService.PinnedKeys`); there is no environment-variable or data-folder fallback (`MANTICORE_SIGNING_PUBKEY` was removed). The database on disk is hashed and checked before it is accepted (`VerifyDatabaseOnDisk`). |
| Decompression bomb in a feed / database | `BoundedGunZip` caps real decompressed bytes (512 MB database, 256 MB index/KEV, 128 MB YARA archive, 50 000 entries). |
| Tampered `settings.json` (protection switched off, dangerous exclusions added) | `SettingsIntegrity` writes an HMAC-SHA256 envelope `settings.json.sig` (`manticore-settings-sig-v2:`) keyed by a random 32-byte secret in `settings.key` next to it, wrapped with DPAPI (`CryptProtectData`, current user) on Windows; a mismatch, or an envelope whose key file is gone, falls back to safe defaults. Legacy v1 envelopes (key derived from the file path) are still accepted and upgraded on the next save. |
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

## 8) Key rotation

Two independent key families are pinned in the binary. Rotating either one is a
code change plus a release, because there is no runtime fallback (by design).

### 8.1 Signature-manifest keys (`SignatureUpdateService.PinnedKeys`)

| Key id | Public key file | Used for |
|---|---|---|
| `manticore-release-2027q1` | `data/keys/manticore-release-2027q1.pub` | the shipped `manifest.json` (2.21.14, `manifest_version` 3, signed 2027-01-01) |
| `manticore-license-2027q1` | `data/keys/manticore-license-2027q1.pub` | vendor **licence** key (§8.2) — pinned here too so one allowlist covers every trusted key |
| `manticore-release-local` | `data/keys/manticore-release-local.pub` | previous signer; kept for old clients, **no longer used for the shipped manifest** |
| (3 further keys) | `data/keys/*.pub` | future/rotated manifest signers |

> **Note (2027-01-01):** `manticore-release-2027q1` is a **bootstrap key**: its
> private half is held outside the repository by the vendor and must be moved to
> a vault/HSM before the first commercial release (see §8.2 and
> `docs/RELEASE-CHECKLIST-FA.md`). The shipped `manifest.json` was re-signed
> because the previous one no longer matched `data/signatures.json`
> (stale `database_sha256`/`entry_count`/`version`, and a signature that did not
> verify against any published key).

`PinnedKeys` is a **set**: several keys may be trusted at once, which is what
makes a rotation possible without breaking old clients.

**What the manifest signature covers.** `manifest_version` 3 signs
`version`, lower-case `database_sha256`, `published_at` (UTC round-trip `O`),
`entry_count` **and** the lower-case `ml_model_sha256`, joined by newlines
(`SignatureUpdateService.CanonicalPayload`). Adding the model hash to the signed
payload is why the shipped manifest was re-signed at version 3: before that the
model hash was only written next to the manifest, so a client could be served a
swapped `ml-model.json` together with an old signed manifest whose recorded hash
still matched nothing but the file's name. Version 2 manifests (four fields) and
legacy hash-only manifests are still accepted, so clients that predate the
rotation keep updating; `manticore check-manifest` prints an extra
`ml model hash` line for version 3.

Rotation procedure:

1. Generate the new key pair **offline** (HSM or an air-gapped machine):
   `openssl ecparam -genkey -name prime256v1 -noout -out new.key`.
2. Commit only the public half as `data/keys/<new-key-id>.pub`.
3. Add `<new-key-id>` to `SignatureUpdateService.PinnedKeys` (keep the old entry
   for at least one release cycle).
4. Sign a new `manifest.json` with the new key id (`manticore sign-manifest`).
5. Release; clients that still only know the old key keep working until the next
   update, then accept both.
6. Remove the old entry in the following release.

> **Never** commit a private key. `data/keys/` contains public keys only; the
> private keys for `manticore-release-2027q1` and `manticore-release-local` are
> not in this repository. In CI the private half is the `SIGNING_KEY_PEM` secret.

### 8.2 Vendor licence key (`LicenseService.VendorPublicKeyBase64`)

`VendorKeyId` is now `manticore-license-2027q1` (rotated on 2027-01-01). The
pinned public key is published as `data/keys/manticore-license-2027q1.pub` and is
also listed in `SignatureUpdateService.PinnedKeys` so one allowlist covers every
key the product trusts.

| Key id | Status | Where |
|---|---|---|
| `manticore-license-2027q1` | **current** vendor licence key | `License.cs`, `data/keys/manticore-license-2027q1.pub` |
| `manticore-release-local` | **retired** (`LicenseService.RetiredVendorKeyIds`) | rejected with a "re-issue the license" message |

The private half is **not** in the repository (it lives in the vendor's vault /
HSM); it is never a CI secret because licences are issued offline. Before the
first commercial release, move it into a vault/HSM and follow the rotation steps
below.

Rotation procedure:

1. Generate the vendor licence key pair offline (HSM preferred) with
   `manticore license-keygen vendor.pem`.
2. Replace `VendorPublicKeyBase64` and `VendorKeyId` in
   `src/Manticore.Update/License.cs`, add the old id to `RetiredVendorKeyIds`,
   and publish the public half as `data/keys/<new-key-id>.pub`.
3. Re-issue every outstanding licence with the new key id — licences signed with
   a retired key fail verification with an explicit message
   (`LicenseService.Verify`).
4. Keep the private key out of the repository and out of CI; issue licences from
   an offline tool.

### 8.3 Authenticode

The signing certificate (`SIGNING_CERT_PFX` / `SIGNING_CERT_PASSWORD`) is a
repository secret. Since 2.37.2 the release workflow **fails** when it is missing
unless the repository variable `SIGNING_REQUIRED=false` is set. Renew the
certificate before it expires; an expired certificate makes `signtool` fail and
the workflow stops at the signing step.

---

## 9) Contact

- Security reports: security@manticore.security (placeholder until the real mailbox exists)
- General support: support@manticore.security (Pro/Enterprise customers: the channel in
  their contract, 24 h SLA)
- This document is reviewed with every minor release.
