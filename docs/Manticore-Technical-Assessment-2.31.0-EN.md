# Manticore Technical Assessment — Version 2.31.0

**Replacing dead feeds, a bigger signature database and an automated installer**
December 2026 · version 2.31.0 · 405 tests green · 0 compile errors

---

## 1) Executive summary

Version 2.31.0 replaces three public feeds that had stopped answering with fresh
sources, adds a reader for the official Cisco Talos repository, and moves the MSI
build into CI. A live run on this machine: **35 of 45 feeds answered** and the
signature database grew from **94,965** to **101,716** signatures.

| Metric | Value |
|---|---|
| Version | 2.31.0 |
| Tests | 405 (all green) |
| Release build | 0 errors, 0 warnings |
| Feeds answering | 35 of 45 |
| Signature database | 94,965 → 101,716 (+6,751) |
| Release packages | `Manticore-2.31.0-win64.msi` (68 MB) · `Manticore-Setup-2.31.0-win64.zip` (170 MB) · `Manticore-v2.31.0-win64.zip` (104 MB) |
| New API | `OpenThreatImporter.TalosIocTarGz`, `ThreatFeedFormat.TalosIocTarGz` |

---

## 2) The feeds that had stopped working

| Old feed | Symptom | Replacement |
|---|---|---|
| `clamav-daily` (database.clamav.net) | HTTP 403 from datacentres | `ipsum-level2` and `ipsum-level4` |
| `cisco-talos-ip-blacklist` (talosintelligence.com) | HTTP 403 (WAF) | `cisco-talos-iocs` — the official GitHub repository |
| `urlhaus-hostfile` (abuse.ch) | HTTP 410 Gone | `ipsum-level3` + `digitalside-ips` + `digitalside-domains` |

`phishing-database` was removed as well, after it started answering 404: the
`mitchellkrogza/Phishing.Database` repository moved to
`Phishing-Database/Phishing.Database` and its old flat files no longer exist.
Phishing Army and the Blocklist Project take its place.

---

## 3) The new Cisco Talos reader

The `Cisco-Talos/IOCs` repository is laid out by year and month, and each folder
holds a `.txt` of IPs, domains and hashes plus a `.json` of STIX. The new method
`OpenThreatImporter.TalosIocTarGz(byte[] archive, int maxEntries, List<string> warnings)`
opens the `tar.gz` and:

- parses every `.txt` line as an IP, a domain or a hash (32 or 64 hex digits);
  sinkhole IPs (`0.0.0.0`, `127.0.0.1` and their IPv6 equivalents) are dropped.
- pulls hash strings out of the `.json` files with a regex instead of parsing the
  full STIX, so memory stays low.
- derives the campaign name from the file name and attaches it to both outputs
  (`SignatureEntry` and `NetworkIndicator`).
- honours `MaxEntries` (15,000 by default) and skips files larger than
  `MaxIocFileBytes` with a warning.

---

## 4) Result of the live run

```
success=True  v=2.21.0+feeds  total=101716  added=6751  ok=35/45
```

The feeds that still failed fall into two groups, and both behave correctly:

- **They need a key**: `malwarebazaar-hourly`, `threatfox-export`, `otx-pulses` —
  enabled by setting `MANTICORE_ABUSECH_AUTH_KEY` or `MANTICORE_OTX_API_KEY`.
- **They are blocked on this network**: `openphish`, `cins-badguys`, `exploitdb`,
  `chaitin-xray-pocs` — socket error `10013`, recorded as a failed source without
  stopping the rest.

---

## 5) Update stability (since 2.30.0)

- A per-feed timeout (`TaskCanceledException` when the user did not cancel) no
  longer cancels all of `UpdateAsync`; only that one source fails.
- A failed run never rewrites or shrinks `signatures.json`.
- The version comparison ignores the `+feeds` suffix, so a same-version signed
  pack is accepted and, if smaller than the feed-enriched database, is merged
  into it instead of replacing it.

---

## 6) Installer and CI

The new workflow `.github/workflows/package.yml` (11 steps):

1. reads the version from a manual input, a `v*` tag or `Directory.Build.props`.
2. publishes `Manticore.App`, `Manticore.Cli` and `Manticore.Setup`
   self-contained for win-x64.
3. installs WiX v3 and generates the `.wxs` with `installer/gen-wxs.py`.
4. runs `candle.exe` and `light.exe` to produce the MSI.
5. builds `Manticore-Setup-<ver>-win64.zip`.
6. uploads both as artifacts and attaches them to the tag release.

With tag `v2.31.0` both workflows (`Release` and `Package (MSI)`) succeeded and the
release at
[`v2.31.0`](https://github.com/cloudlocki9020/MyAntivirus-Manticore-/releases/tag/v2.31.0)
was published with the MSI and the zips.

---

## 7) Summary

405 green tests, a Release build with no errors, a 101,716-entry signature
database, 45 active feeds of which 35 answered in a live run, and an installer
that is no longer built by hand.
