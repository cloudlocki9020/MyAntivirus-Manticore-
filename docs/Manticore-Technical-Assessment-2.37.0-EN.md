# Manticore Technical Assessment — Version 2.37.0

**Closing the known limits: PDF RunLength decoding, pinned update publisher, signed release wiring and the Windows-layer gate**
December 2026 · version 2.37.0 · 3 green CI jobs (`build-test`, `windows-test`, `windows-layers`)

---

## 1) Executive summary

Version 2.37.0 closes the remaining code-level items of the README "Known limits"
section and documents the ones that are environment-dependent. The release adds
RunLengthDecode to the PDF stream decoder, pins the update publisher by default,
wires Authenticode signing into the release workflow, builds the kernel minifilter
on a Windows runner, and turns the `windows-layers` job into a real gate over
`manticore probe --json`.

| Metric | Value |
|---|---|
| Version | 2.37.0 |
| CI jobs | `build-test` · `windows-test` · `windows-layers` — all green |
| PDF stream filters decoded | FlateDecode · ASCIIHexDecode · ASCII85Decode · LZWDecode · RunLengthDecode |
| Pinned update publisher | `ProductUpdateInstaller.DefaultSignerSubject` (`Manticore`) |
| Tag / release | `v2.37.0` |

---

## 2) What changed in this version

### PDF document inspection

* **RunLengthDecode** (`/RunLengthDecode`, `/RL`): the decoder
  `TryDecodeRunLength` now decodes the PDF RunLength format — a length byte `n`
  terminates the stream at 128, copies `n + 1` literal bytes when `n < 128`, and
  repeats one byte `257 − n` times when `n > 128`. Output is bounded by the
  existing per-stream budget, so a RunLength bomb cannot exhaust memory. Streams
  encoded this way previously reached the analyzer only as raw bytes, so
  `/JavaScript` or `/OpenAction` inside them was invisible.
* **Encrypted PDFs**: a document that opens with an empty password (Standard
  security handler: RC4, AES-128 `/AESV2`, AES-256 `/AESV3` V5/R6) is decrypted and
  scanned; a document with a real password is reported as `Info.PDF.Encrypted`
  (never clean). Object streams are located by the *last* object header before
  the stream and the `/Length` entry is read only from that object's own
  dictionary.

### Binary update and code signing

* **Pinned publisher by default**: `ProductUpdateInstaller.ExpectedSignerSubject`
  now defaults to `DefaultSignerSubject` (`Manticore`) instead of `null`. Before
  this change the publisher pin only applied when `MANTICORE_SIGNER_SUBJECT` was
  set, so any valid certificate — including a third party's — was accepted. Two
  tests cover the default (`Install_RejectsPayloadWhoseSignerIsNotThePinnedPublisherByDefault`
  and `Install_AcceptsPayloadSignedByDefaultPinnedPublisher`).
* **Authenticode signing order**: `release.yml` signs the produced EXE/DLL files
  *before* the zip/MSI/setup package is built (and signs the MSI as well), gated on
  `SIGNING_CERT_PFX` / `SIGNING_CERT_PASSWORD`.
* **Self-restart after install**: `MainWindow.Updates.cs` restarts the app after a
  successful updates; arguments are passed through `ProcessStartInfo.ArgumentList`.

### Windows-only layers and the kernel driver

* **`windows-layers` gate**: the job runs `manticore probe --json` on a real
  Windows host and fails the build if `amsi`, `tls` or `firewall` does not report
  `ok`. Layers that need an elevated console or the signed driver (`etw`, `wfp`,
  `minifilter`, `rawsocket`, `windivert`) are recorded in the `probe-evidence`
  artifact and are not build gates.
* **Minifilter build**: `native/minifilter/ManticoreMinifilter.vcxproj` and
  `.github/workflows/driver.yml` build the driver on a Windows runner. Signing the
  `.sys` requires an EV certificate and Microsoft Attestation Signing
  (`docs/code-signing.md`); no package installs the unsigned driver.

---

## 3) Known limits after this version

| Item | Status |
|---|---|
| Kernel minifilter | source + WDK project + CI build; signing needs an EV certificate — environment-dependent |
| Windows-only layers | gated by `windows-layers` for AMSI/TLS/Firewall; ETW/WFP/minifilter need elevation or a signed driver |
| Authenticode signing | wired into `release.yml`; requires `SIGNING_CERT_PFX` / `SIGNING_CERT_PASSWORD` secrets |
| Signature database | 10,536 entries (v2.21.13), manifest signed; feeds merge into an unsigned `+feeds` database |
| ML classifier | logistic regression over 12 PE features, 600 samples, accuracy 0.9917; small corpus model |
| Keyed feeds | 5 feeds skipped until `MANTICORE_ABUSECH_AUTH_KEY` / `MANTICORE_OTX_API_KEY` are set |
| PDF stream filters | FlateDecode, ASCIIHexDecode, ASCII85Decode, LZWDecode, RunLengthDecode decoded; CCITTFax/DCT/JBIG2/JPX are image data |

---

## 4) Verification

* `build-test` — builds with `-warnaserror` and runs `Manticore.Tests` on Linux.
* `windows-test` — builds and runs the Windows test projects on `windows-latest`.
* `windows-layers` — runs `manticore probe --json` and asserts `amsi`, `tls`,
  `firewall` are `ok`.
* PDF decryption: `PdfRtfDocumentTests` covers Flate, ASCIIHex, ASCII85, filter
  chains, LZW (`Pdf_LzwEncodedStreamWithJavaScript_IsDecoded`), RunLength
  (`Pdf_RunLengthEncodedStreamWithJavaScript_IsDecoded`) and encrypted documents
  (RC4, AES-128, AES-256, wrong user key).

---

## 5) Tag / release

`v2.37.0` on `main` — `Manticore-2.37.0-win64.msi`,
`Manticore-v2.37.0-win64.zip`, `Manticore-Setup-2.37.0-win64.zip`.
