# Manticore Kernel Minifilter

Source and INF for the file-system minifilter behind the user-mode
`MinifilterClient` (`src/Manticore.Realtime/Kernel/`).

Building the driver requires the Windows Driver Kit (WDK) on Windows and a
test/production code-signing certificate. The driver cannot be compiled on
Linux, so the `.sys` is not checked into `dist/`.

Steps on a Windows build machine (Administrator):

1. Install Visual Studio 2022 + WDK 10, open a "x64 Native Tools" prompt.
2. Build `ManticoreMinifilter.c` against `fltKernel.lib` and produce
   `ManticoreMinifilter.sys`. The WDK project file is checked in, so a plain
   MSBuild works without creating a project by hand:

   ```
   msbuild native\minifilter\ManticoreMinifilter.vcxproj /p:Configuration=Release /p:Platform=x64
   ```

   The output is `native/minifilter/x64/Release/ManticoreMinifilter.sys`.
3. Sign with `signtool sign /fd SHA256 /a /tr <timestamp-url> ManticoreMinifilter.sys`.
4. Stage next to the INF and create the catalog with `Inf2Cat`, then install:

```
pnputil /add-driver ManticoreMinifilter.inf /install
sc create ManticoreMinifilter type= filesys binPath= System32\drivers\ManticoreMinifilter.sys
sc start ManticoreMinifilter
```

The driver listens on the communication port `\ManticoreMinifilterPort` and
sends framed events matching `MinifilterProtocol` (see the C# file for the
header layout). If no user-mode client is connected, the driver allows the
operation so the system never blocks.

## Port authentication

A single client at a time may connect; a second connection is refused with
`STATUS_ACCESS_DENIED`. The user-mode service creates a random 32-byte
connection cookie in the ACL-protected data folder
(`%LocalAppData%\Manticore\data\minifilter.cookie`) and passes it as the
connection context (`FilterConnectCommunicationPort`). The driver reads the
same file from `\??\SystemRoot\System32\drivers\ManticoreMinifilter.cookie`
before creating the port and rejects any connection whose context does not
match. The installer (or an elevated setup step) must copy the cookie file to
that path; without it the driver accepts the connection in bootstrap mode but
never blocks on it.

A reply blocks an operation only when both `MANTICORE_FLAG_BLOCK (0x0001)` and
`MANTICORE_FLAG_AUTHENTICATED (0x0004)` are set. A spoofed client cannot lock
files for the whole system by sending a hand-crafted "block" reply.
