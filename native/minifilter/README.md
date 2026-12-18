# Manticore Kernel Minifilter

Source and INF for the file-system minifilter behind the user-mode
`MinifilterClient` (`src/Manticore.Realtime/Kernel/`).

Building the driver requires the Windows Driver Kit (WDK) on Windows and a
test/production code-signing certificate. The driver cannot be compiled on
Linux, so the `.sys` is not checked into `dist/`.

Steps on a Windows build machine (Administrator):

1. Install Visual Studio 2022 + WDK 10, open a "x64 Native Tools" prompt.
2. Build `ManticoreMinifilter.c` against `fltKernel.lib` and produce
   `ManticoreMinifilter.sys` (or add the file to an empty WDK filter project).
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
