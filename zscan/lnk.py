"""Windows shortcut (.lnk) files: what they start, and with which command line.

Since Office blocks macros from the internet by default, shortcut files mailed in zips and ISO
images have become a favourite first stage: a "document" shortcut whose target is PowerShell or
mshta with a command line. Shortcuts store their text as UTF-16, which the byte-level string
checks do not read, and Explorer shows only the first 260 characters of the arguments, so
attackers pad the command line with whitespace to push the real part out of sight
(ZDI-CAN-25373). Layout from [MS-SHLLINK].
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

from . import names
from .analysis import Finding, string_findings

MAGIC = b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"

HAS_IDLIST, HAS_LINKINFO, HAS_NAME, HAS_RELPATH, HAS_WORKDIR, HAS_ARGS, HAS_ICON, IS_UNICODE = (
    1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80)
SW_SHOWMINNOACTIVE = 7

# Programs that run whatever command line they are given.
INTERPRETERS = ("powershell", "pwsh", "cmd", "mshta", "wscript", "cscript", "rundll32", "regsvr32",
                "msiexec", "bitsadmin", "certutil", "curl", "conhost", "forfiles", "wmic", "hh",
                "installutil", "regasm", "regsvcs", "msbuild", "schtasks")
_INTERP = re.compile(r"(?:^|[\\/])(" + "|".join(INTERPRETERS) + r")(?:\.exe)?$", re.I)
_INTERP_IN_IDLIST = re.compile(rb"(" + b"|".join(n.encode() for n in INTERPRETERS) + rb")\.exe", re.I)
# What turns an interpreter shortcut from a Start-menu convenience into a first stage: the
# network, hiding or encoding switches, and folders any program can write to.
RISKY_ARGS = re.compile(r"https?:|ftp:|\\\\[\w.-]+\\|-e(nc(odedcommand)?)?\s|-w(indowstyle)?\s+h|hidden|"
                        r"iex\b|invoke-(expression|webrequest|restmethod)|downloadstring|downloadfile|"
                        r"frombase64|bitstransfer|%temp%|\\temp\\|appdata|\\users\\public|\\downloads\\|"
                        r"javascript:|vbscript:|\.(hta|js|jse|vbs|vbe|wsf|ps1)\b", re.I)
EXPLORER_SHOWS = 260        # characters of the arguments Explorer's properties dialog shows
_INSTALLED = re.compile(r"\\(?:windows|program files(?: \(x86\))?)\\", re.I)


@dataclass
class Shortcut:
    flags: int = 0
    show: int = 1
    target: str = ""
    strings: dict = field(default_factory=dict)    # name, relpath, workdir, args, icon


def parse(data: bytes) -> Shortcut | None:
    if not data.startswith(MAGIC) or len(data) < 0x4C:
        return None
    s = Shortcut()
    s.flags = struct.unpack_from("<I", data, 0x14)[0]
    s.show = struct.unpack_from("<I", data, 0x3C)[0]
    pos = 0x4C
    if s.flags & HAS_IDLIST:
        (size,) = struct.unpack_from("<H", data, pos)
        idlist = data[pos + 2:pos + 2 + size]
        pos += 2 + size
        m = _INTERP_IN_IDLIST.search(idlist) or _INTERP_IN_IDLIST.search(idlist.replace(b"\0", b""))
        if m:
            s.target = m.group(0).decode("latin-1")
    if s.flags & HAS_LINKINFO:
        if pos + 28 > len(data):
            return s
        size, hdr, li_flags, _vol, base_off = struct.unpack_from("<IIIII", data, pos)
        if li_flags & 1 and 0 < base_off < size:
            end = data.find(b"\0", pos + base_off, pos + size)
            if end > 0:
                s.target = data[pos + base_off:end].decode("latin-1")
        pos += max(size, 4)
    wide = bool(s.flags & IS_UNICODE)
    for flag, name in ((HAS_NAME, "name"), (HAS_RELPATH, "relpath"), (HAS_WORKDIR, "workdir"),
                       (HAS_ARGS, "args"), (HAS_ICON, "icon")):
        if not s.flags & flag:
            continue
        if pos + 2 > len(data):
            break
        (count,) = struct.unpack_from("<H", data, pos)
        pos += 2
        n = count * 2 if wide else count
        raw = data[pos:pos + n]
        pos += n
        s.strings[name] = raw.decode("utf-16-le" if wide else "latin-1", "replace")
    if not s.target and s.strings.get("relpath"):
        s.target = s.strings["relpath"]
    return s


def lnk_findings(data: bytes, name: str = "") -> list:
    try:
        s = parse(data)
    except struct.error:
        return [Finding("lnk", "Damaged shortcut file", 2, "its structure ends early")]
    if s is None:
        return []
    args = s.strings.get("args", "")
    target = s.target.strip()
    shown = f"{target or 'unknown target'} {args.strip()[:150]}".strip()
    out = []
    program = target.rstrip("\0 ").replace('"', "")
    interp = _INTERP.search(program)
    if interp and args.strip():
        hidden = " (window minimised)" if s.show == SW_SHOWMINNOACTIVE else ""
        risky = RISKY_ARGS.search(args)
        if risky or hidden:
            out.append(Finding("lnk", f"Shortcut runs {interp.group(1).lower()} with a risky command line{hidden}",
                               4, shown))
        else:
            # Start-menu entries do this too: "Developer Command Prompt" is cmd.exe /k VsDevCmd.bat.
            out.append(Finding("lnk", f"Shortcut runs {interp.group(1).lower()} with a command line", 2, shown))
    lead = len(args) - len(args.lstrip())
    if len(args) > EXPLORER_SHOWS and (lead >= 50 or len(args.strip()) > EXPLORER_SHOWS):
        out.append(Finding("lnk", "Shortcut hides its command line past what Explorer shows", 4 if lead >= 50 else 3,
                           f"{len(args)} characters, {lead} of them leading whitespace"))
    icon = s.strings.get("icon", "").lower()
    if interp and re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt)$|shell32\.dll|imageres\.dll|msedge|acro", icon):
        out.append(Finding("lnk", "Shortcut to a command interpreter wears a document icon", 2, icon[:120]))
    if names.split(name).document and (interp or names.split(program).ending in names.RUNS - {"lnk"}
                                       and not _INSTALLED.search(program)):
        # Windows' lists of recent files hold an Invoice.pdf.lnk too, but that one opens Invoice.pdf. An
        # installed program is a viewer: installers make a ReadMe.txt.lnk that starts Notepad.
        out.append(Finding("lnk", "Shortcut with the name of a document starts a program", 3, shown))
    if args:
        # The command line is UTF-16 inside the file: give it the same checks as any script.
        out += [f for f in string_findings(args.encode("utf-8", "replace")) if f.severity >= 2]
    return out
