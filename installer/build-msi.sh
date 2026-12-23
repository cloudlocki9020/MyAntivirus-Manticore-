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
out="${2:-$root/dist/Manticore-2.17.0-win64.msi}"
wxs="$(mktemp -t manticore-XXXXXX.wxs)"

python3 "$root/installer/gen-wxs.py" "$payload" "$wxs"
wixl -a x64 -o "$out" "$wxs"

# Regression guard: an MSI built without -a x64 lands in "Program Files (x86)"
# on 64-bit Windows. Fail the build unless the template really says x64 and
# the install directory resolves to ProgramFiles64Folder.
if command -v msiinfo >/dev/null; then
  template="$(msiinfo export "$out" _SummaryInformation | awk '$1==7 {print $2}')"
  installdir="$(msiinfo export "$out" Directory | awk '$1=="INSTALLDIR" {print $2}')"
  case "$template" in x64*) ;; *) echo "ERROR: MSI template is '$template', expected x64" >&2; exit 1;; esac
  [ "$installdir" = "ProgramFiles64Folder" ] || { echo "ERROR: INSTALLDIR is '$installdir', expected ProgramFiles64Folder" >&2; exit 1; }
  echo "verified: x64 package, installs to Program Files"
fi
echo "built $out"
