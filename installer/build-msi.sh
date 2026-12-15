#!/usr/bin/env bash
# Build the Windows installer from a staged payload folder.
#
#   ./installer/build-msi.sh [payload-dir] [output.msi]
#
# The payload is the self-contained win-x64 app tree (Manticore.exe, the
# managed assemblies, the .NET runtime and data/signatures.json). Needs
# python3 and wixl from msitools.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
payload="${1:-$root/dist/Manticore-win64}"
out="${2:-$root/dist/Manticore-1.0-win64.msi}"
wxs="$(mktemp -t manticore-XXXXXX.wxs)"

python3 "$root/installer/gen-wxs.py" "$payload" "$wxs"
wixl -o "$out" "$wxs"
echo "built $out"
