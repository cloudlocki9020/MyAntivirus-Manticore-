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
version="${MANTICORE_VERSION:-$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$root/Directory.Build.props" 2>/dev/null | head -1)}"
version="${version:-2.26.0}"
out="${2:-$root/dist/Manticore-$version-win64.msi}"
wxs="$(mktemp -t manticore-XXXXXX.wxs)"

# --- tool preflight: fail with an actionable message instead of a bare
# "command not found" halfway through the build.
if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
  echo "ERROR: python3 is required to generate the WiX template (install Python 3)." >&2; exit 1
fi
py="$(command -v python3 || command -v python)"
if ! command -v wixl >/dev/null 2>&1; then
  echo "ERROR: wixl is not installed. Install msitools (Debian/Ubuntu: sudo apt install msitools; macOS: brew install msitools) or use the Windows WDK + WiX toolset." >&2
  echo "       Alternatively build on Windows: candle.exe + light.exe over installer/Manticore.wxs." >&2
  if [ "${MANTICORE_MSI_OPTIONAL:-0}" = "1" ]; then
    echo "MANTICORE_MSI_OPTIONAL=1: skipping MSI build." >&2
    exit 0
  fi
  exit 1
fi
if [ ! -d "$payload" ]; then
  echo "ERROR: payload folder '$payload' does not exist. Publish the app first:" >&2
  echo "       dotnet publish src/Manticore.App/Manticore.App.csproj -c Release -r win-x64 --self-contained true -o $payload" >&2
  exit 1
fi

MANTICORE_VERSION="$version" "$py" "$root/installer/gen-wxs.py" "$payload" "$wxs" "$version"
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
