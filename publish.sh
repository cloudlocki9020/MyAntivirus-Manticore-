#!/usr/bin/env bash
# ساخت نسخهٔ توزیع‌شدنی (win-x64) — خروجی در dist/Manticore-<version>-win64
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd)"
version="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$root/Directory.Build.props" | head -1)"
out="$root/dist/Manticore-$version-win64"
rm -rf "$out"
dotnet publish "$root/src/Manticore.App/Manticore.App.csproj" -c Release -r win-x64 --self-contained false -o "$out"
dotnet publish "$root/src/Manticore.Cli/Manticore.Cli.csproj" -c Release -r win-x64 --self-contained false -o "$out/cli"
py="$(command -v python3 || command -v python)"
"$py" "$root/installer/stage-payload.py" "$out" "$root/data"
echo "built $out"
# --- بستهٔ نصب (setup): نصاب WPF + payload + zip ---
setuppub="$root/dist/ManticoreSetup-publish"
rm -rf "$setuppub"
dotnet publish "$root/src/Manticore.Setup/Manticore.Setup.csproj" -c Release -r win-x64 --self-contained true -o "$setuppub"
"$py" "$root/installer/make-setup-package.py" "$out" "$setuppub" "$root/dist/Manticore-Setup-$version-win64" "$version"
( cd "$root/dist" && powershell -NoProfile -Command "Compress-Archive -Path 'Manticore-Setup-$version-win64' -DestinationPath 'Manticore-Setup-$version-win64.zip' -Force" )
echo "built $root/dist/Manticore-Setup-$version-win64 (+ .zip)"

