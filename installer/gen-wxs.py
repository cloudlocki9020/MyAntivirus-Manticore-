#!/usr/bin/env python3
"""Generate the WiX source for the Manticore MSI from a staged payload folder.

usage: gen-wxs.py <payload-dir> <output.wxs>
"""
import os
import sys
import uuid

# Windows paths are case-insensitive, so shipping cli\Manticore.dll next to
# cli\manticore.dll would make the two overwrite each other during install.
# The stale Manticore.dll is an old copy of the GUI assembly; the CLI host
# loads manticore.dll, so that is the one to keep.
IGNORED_FILES = {"cli\\Manticore.dll"}

UPGRADE = "8F2A61C4-9C3D-4B77-9E15-3A5D2B7C4E90"
NS = uuid.UUID("6f9619ff-8b86-d011-b42d-00c04fc964ff")


def gid(key):
    return str(uuid.uuid5(NS, key)).upper()


def esc(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;"))


def dir_id(d):
    return "TARGETDIR" if d == "" else "d_" + "".join(c if c.isalnum() else "_" for c in d)


def main():
    payload, out = sys.argv[1], sys.argv[2]
    # نسخهٔ محصول: از آرگومان سوم، وگرنه از متغیر محیطی MANTICORE_VERSION، وگرنه
    # از Directory.Build.props تا نسخه در چند جا هاردکد نشود.
    version = sys.argv[3] if len(sys.argv) > 3 else os.environ.get("MANTICORE_VERSION")
    if not version:
        props = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Directory.Build.props")
        try:
            import re
            with open(props, encoding="utf-8") as fh:
                m = re.search(r"<Version>([^<]+)</Version>", fh.read())
                if m:
                    version = m.group(1).strip()
        except OSError:
            pass
    version = version or "2.28.0"
    payload = os.path.abspath(payload)
    # مسیر نسبی exe نصاب (ManticoreSetup.exe) نسبت به پوشهٔ فایل wxs خروجی
    setup_publish = os.path.abspath(os.environ.get("MANTICORE_SETUP_PUBLISH") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "dist", "ManticoreSetup-publish"))
    setup_exe = os.path.relpath(os.path.join(setup_publish, "ManticoreSetup.exe"),
                                os.path.dirname(os.path.abspath(out))).replace(os.sep, "/")
    if not os.path.exists(os.path.join(setup_publish, "ManticoreSetup.exe")):
        # بدون نصاب همراه، MSI هنوز باید ساخته شود؛ فایل ناموجود را با مسیر
        # نسبیِ مورد انتظار ثبت می‌کنیم تا خطای wix صریح باشد.
        print(f"WARNING: ManticoreSetup.exe not found under {setup_publish}; MSI will reference it anyway", file=sys.stderr)

    files = []
    for root, dnames, fnames in os.walk(payload):
        dnames.sort()
        for f in sorted(fnames):
            full = os.path.join(root, f)
            rel = os.path.relpath(full, payload).replace(os.sep, "\\")
            if rel in IGNORED_FILES:
                continue
            files.append((rel, full))

    tree = {""}
    for rel, _ in files:
        parts = rel.split("\\")
        for i in range(1, len(parts)):
            tree.add("\\".join(parts[:i]))

    children = {}
    for d in sorted(tree):
        if d == "":
            continue
        parent = "\\".join(d.split("\\")[:-1]) if "\\" in d else ""
        children.setdefault(parent, []).append(d)

    by_dir = {}
    for rel, full in files:
        by_dir.setdefault("\\".join(rel.split("\\")[:-1]), []).append((rel, full))

    lines = ['<?xml version="1.0" encoding="utf-8"?>',
             '<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">',
             f'  <Product Id="*" Name="Manticore Security Suite" Language="1033" '
             f'Version="{esc(version)}" Manufacturer="Manticore" UpgradeCode="{UPGRADE}">',
             '    <Package Id="*" Keywords="Installer" Description="Manticore Security Suite installer" '
             'Comments="Manticore antivirus for Windows" Manufacturer="Manticore" '
             'InstallerVersion="500" Compressed="yes" InstallScope="perMachine" Platform="x64" />',
             '    <MajorUpgrade DowngradeErrorMessage="A newer version of Manticore is already installed." />',
             '    <Media Id="1" Cabinet="Manticore.cab" EmbedCab="yes" />',
             '    <Property Id="ARPNOMODIFY" Value="1" />',
             '    <Property Id="ARPNOREPAIR" Value="1" />',
             '    <Property Id="ARPREADME" Value="[INSTALLDIR]README.txt" />',
             '    <Property Id="ARPPRODUCTICON" Value="ManticoreIcon" />',
             '    <Property Id="ARPUNINSTALLER" Value="[INSTALLDIR]ManticoreSetup.exe" />',
             '    <Property Id="ARPCOMMENTS" Value="Manticore antivirus for Windows" />',
             f'    <Icon Id="ManticoreIcon" SourceFile="{esc(os.path.relpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "Manticore.App", "brand", "Manticore.ico"), os.path.dirname(os.path.abspath(out))).replace(os.sep, "/"))}" />',
             '    <Property Id="ARPHELPLINK" Value="https://github.com/cloudlocki9020/MyAntivirus-Manticore-" />',
             '    <Directory Id="TARGETDIR" Name="SourceDir">',
             '      <Directory Id="ProgramFiles64Folder">',
             '        <Directory Id="INSTALLDIR" Name="Manticore">']

    def emit_dirs(parent_rel, indent):
        for d in children.get(parent_rel, []):
            lines.append(f'{indent}<Directory Id="{dir_id(d)}" Name="{esc(d.split(chr(92))[-1])}">')
            emit_dirs(d, indent + "  ")
            lines.append(f'{indent}</Directory>')

    emit_dirs("", "          ")
    lines.append('        </Directory>')
    lines.append('      </Directory>')
    lines.append('      <Directory Id="ProgramMenuFolder">')
    lines.append('        <Directory Id="ApplicationProgramsFolder" Name="Manticore" />')
    lines.append('      </Directory>')
    lines.append('      <Directory Id="DesktopFolder" Name="Desktop" />')
    lines.append('    </Directory>')

    main_comps, cli_comps, data_comps = [], [], []
    for parent in sorted(by_dir):
        lines.append(f'    <DirectoryRef Id="{dir_id(parent) if parent else "INSTALLDIR"}">')
        for rel, full in by_dir[parent]:
            name = rel.split("\\")[-1]
            cid = "c_" + "".join(c if c.isalnum() else "_" for c in rel)
            fid = "f_" + "".join(c if c.isalnum() else "_" for c in rel)
            src = os.path.relpath(full, os.path.dirname(os.path.abspath(out))).replace(os.sep, "/")
            lines.append(f'      <Component Id="{cid}" Guid="{gid(rel)}" Win64="yes">')
            lines.append(f'        <File Id="{fid}" Name="{esc(name)}" Source="{esc(src)}" KeyPath="yes" />')
            lines.append('      </Component>')
            if rel.lower().startswith("cli\\"):
                cli_comps.append(cid)
            elif rel.lower().startswith("data\\"):
                data_comps.append(cid)
            else:
                main_comps.append(cid)
        lines.append('    </DirectoryRef>')

    lines.append('    <DirectoryRef Id="ApplicationProgramsFolder">')
    lines.append(f'      <Component Id="StartMenuShortcut" Guid="{gid("shortcut:startmenu")}" Win64="yes">')
    lines.append('        <Shortcut Id="StartMenuShortcut" Name="Manticore" Description="Manticore Security Suite" '
                 'Target="[INSTALLDIR]Manticore.exe" WorkingDirectory="INSTALLDIR" Icon="ManticoreIcon" />')
    lines.append('        <RemoveFolder Id="RemoveStartMenuFolder" On="uninstall" />')
    lines.append('        <RegistryValue Root="HKCU" Key="Software\\Manticore" Name="StartMenu" Type="integer" Value="1" KeyPath="yes" />')
    lines.append('      </Component>')
    lines.append('    </DirectoryRef>')
    lines.append('    <DirectoryRef Id="DesktopFolder">')
    lines.append(f'      <Component Id="DesktopShortcut" Guid="{gid("shortcut:desktop")}" Win64="yes">')
    lines.append('        <Shortcut Id="DesktopShortcut" Name="Manticore" Description="Manticore Security Suite" '
                 'Target="[INSTALLDIR]Manticore.exe" WorkingDirectory="INSTALLDIR" Icon="ManticoreIcon" />')
    lines.append('        <RegistryValue Root="HKCU" Key="Software\\Manticore" Name="Desktop" Type="integer" Value="1" KeyPath="yes" />')
    lines.append('      </Component>')
    lines.append('    </DirectoryRef>')
    lines.append('    <DirectoryRef Id="INSTALLDIR">')
    # The uninstaller UI (ManticoreSetup.exe) is shipped next to the app so the
    # Control Panel entry can launch it, and so a later uninstall can show the
    # same options UI instead of a bare MSI removal.
    lines.append(f'      <Component Id="Uninstaller" Guid="{gid("file:uninstaller")}" Win64="yes">')
    lines.append('        <File Id="f_ManticoreSetup_exe" Name="ManticoreSetup.exe" '
                 'Source="' + setup_exe + '" KeyPath="yes" />')
    lines.append('      </Component>')
    lines.append(f'      <Component Id="AppPaths" Guid="{gid("registry:apppaths")}" Win64="yes">')
    lines.append('        <RegistryKey Root="HKLM" Key="SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\Manticore.exe">')
    lines.append('          <RegistryValue Type="string" Name="Path" Value="[INSTALLDIR]" />')
    lines.append('          <RegistryValue Type="string" Value="[INSTALLDIR]Manticore.exe" />')
    lines.append('        </RegistryKey>')
    lines.append('      </Component>')
    lines.append('    </DirectoryRef>')

    lines.append('    <Feature Id="Main" Title="Manticore Security Suite" Level="1" Display="expand" '
                 'Description="Manticore antivirus engine and Windows interface.">')
    for c in main_comps + ["StartMenuShortcut", "DesktopShortcut", "AppPaths", "Uninstaller"]:
        lines.append(f'      <ComponentRef Id="{c}" />')
    lines.append('      <Feature Id="Cli" Title="Command line tool" Level="1" '
                 'Description="manticore.exe command line scanner.">')
    for c in cli_comps:
        lines.append(f'        <ComponentRef Id="{c}" />')
    lines.append('      </Feature>')
    lines.append('      <Feature Id="Data" Title="Signature database" Level="1" '
                 'Description="Virus signature database used by the engine.">')
    for c in data_comps:
        lines.append(f'        <ComponentRef Id="{c}" />')
    lines.append('      </Feature>')
    lines.append('    </Feature>')
    lines.append('  </Product>')
    lines.append('</Wix>')

    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"files={len(files)} components={len(files) + 4} -> {out}")


if __name__ == "__main__":
    main()
