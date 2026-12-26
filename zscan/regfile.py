"""Registry files (.reg): what importing one would change.

A .reg file is a text script for regedit; double-clicking it (and accepting one prompt) writes
every value in it. Attackers mail them, and droppers write them, to register malware to start by
itself, to turn Windows Defender off or add exclusions for their folder, or to switch off UAC. This
parses the file as text (REGEDIT4 or version 5.00, ANSI or UTF-16, `hex(2):` expandable strings
included) and reports the values that matter:

- an auto-start value (Run/RunOnce keys, Winlogon Shell/Userinit, Image File Execution Options
  Debugger, AppInit_DLLs, Command Processor AutoRun, Active Setup StubPath, service ImagePath, the
  ms-settings/exefile open command used to bypass UAC, the logon script value) is MED, and HIGH when
  its command has a first-stage shape (interpreter with a download, hidden or encoded command, or a
  program in Temp or AppData);
- turning Windows Defender off (DisableAntiSpyware, DisableRealtimeMonitoring ... set to 1) is
  HIGH, and adding Defender exclusions is MED;
- turning UAC off (EnableLUA = 0) or the consent prompt off (ConsentPromptBehaviorAdmin = 0) is MED.

In a large export (more than 100 keys, as a hive backup has), ordinary auto-start entries are INFO.

Nothing is imported.
"""
from __future__ import annotations

import re

from .analysis import Finding

MAX_SIZE = 8 << 20
GROUP = "regfile"
EXPORT_KEYS = 100
MAX_FINDINGS = 20
_HEADERS = ("windows registry editor version 5.00", "regedit4")
_ROOTS = {"hkcu": "hkey_current_user", "hklm": "hkey_local_machine", "hku": "hkey_users",
          "hkcr": "hkey_classes_root"}

# (key pattern, value-name pattern or None for any value, what it is)
AUTOSTART = [
    (r"\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\(run|runonce|runonceex|runservices|"
     r"runservicesonce)(\\[^\\]+)?$", None, "Run key"),
    (r"\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\policies\\explorer\\run$", None,
     "policy Run key"),
    (r"\\software\\(wow6432node\\)?microsoft\\windows nt\\currentversion\\winlogon$", r"shell|userinit|taskman|"
     r"appsetup", "Winlogon start-up value"),
    (r"\\software\\(wow6432node\\)?microsoft\\windows nt\\currentversion\\image file execution options\\[^\\]+$",
     r"debugger|globalflag", "Image File Execution Options debugger"),
    (r"\\software\\(wow6432node\\)?microsoft\\windows nt\\currentversion\\silentprocessexit\\[^\\]+$",
     r"monitorprocess", "silent process exit monitor"),
    (r"\\software\\(wow6432node\\)?microsoft\\windows nt\\currentversion\\windows$", r"appinit_dlls|load|run",
     "AppInit/load value"),
    (r"\\software\\microsoft\\command processor$", r"autorun", "Command Processor AutoRun"),
    (r"\\software\\microsoft\\active setup\\installed components\\[^\\]+$", r"stubpath", "Active Setup StubPath"),
    (r"\\system\\(currentcontrolset|controlset\d+)\\services\\[^\\]+$", r"imagepath", "service ImagePath"),
    (r"\\software\\classes\\(ms-settings|exefile|mscfile|folder|launcher\.systemsettings)\\shell\\open\\command$",
     None, "UAC-bypass open command"),
    (r"^hkey_current_user\\environment$", r"userinitmprlogonscript", "logon script"),
    (r"\\software\\microsoft\\windows\\currentversion\\explorer\\(user )?shell folders$", r"startup|common startup",
     "Startup folder location"),
]
DEFENDER_OFF = re.compile(r"\\software\\policies\\microsoft\\windows defender(\\real-time protection|\\spynet)?$")
DEFENDER_OFF_VALUES = re.compile(r"disableantispyware|disableantivirus|disablerealtimemonitoring|"
                                 r"disablebehaviormonitoring|disableonaccessprotection|disableioavprotection|"
                                 r"disablescriptscanning|disableblockatfirstseen")
DEFENDER_EXCLUSIONS = re.compile(r"\\microsoft\\windows defender\\exclusions\\(paths|extensions|processes)$")
UAC = re.compile(r"\\software\\microsoft\\windows\\currentversion\\policies\\system$")


def decode(data: bytes) -> str | None:
    if data[:2] == b"\xff\xfe":
        text = data[2:].decode("utf-16-le", "replace")
    elif data[:2] == b"\xfe\xff":
        text = data[2:].decode("utf-16-be", "replace")
    elif b"\0" in data[:200]:
        return None
    else:
        text = data.decode("utf-8-sig", "replace")
    return text if text.lstrip()[:40].lower().startswith(_HEADERS) else None


def _value(raw: str) -> str:
    """A value's data as text: strings unquoted, dword as a number, hex(2)/hex(7) decoded."""
    raw = raw.strip()
    if raw.startswith('"'):
        return raw[1:-1].replace('\\"', '"').replace("\\\\", "\\") if raw.endswith('"') else raw[1:]
    low = raw.lower()
    if low.startswith("dword:"):
        try:
            return str(int(low[6:], 16))
        except ValueError:
            return low[6:]
    m = re.match(r"hex\((2|7)\):(.*)", low, re.S)
    if m:
        try:
            b = bytes(int(x, 16) for x in re.findall(r"[0-9a-f]{2}", m.group(2)))
            return b.decode("utf-16-le", "replace").replace("\0", " ").strip()
        except ValueError:
            return raw
    return raw


_LINE = re.compile(r'(@|"((?:[^"\\]|\\.){0,16400})")\s*=\s*(.*)$')        # Windows allows names of 16,383 characters


def values(text: str) -> list:
    """(key, value name, data) for every value set; key and name lower-case, roots spelled out."""
    out, key = [], ""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        parts = [lines[i]]
        while (last := parts[-1].rstrip()).endswith("\\") and i + 1 < len(lines):       # continued hex lines
            i += 1
            parts[-1:] = last[:-1], lines[i].strip()
        i += 1
        s = "".join(parts).strip()
        if s.startswith("[") and s.endswith("]"):
            key = "" if s.startswith("[-") else s[1:-1].strip().lower()
            root, _, rest = key.partition("\\")
            key = _ROOTS.get(root, root) + ("\\" + rest if rest else "")
            continue
        if not key or not s or s.startswith(";"):
            continue
        m = _LINE.match(s)
        if not m or m.group(3).strip() == "-":
            continue
        name = "" if m.group(1) == "@" else m.group(2).replace('\\"', '"').replace("\\\\", "\\").lower()
        out.append((key, name, _value(m.group(3))))
    return out


_ANY_INTERP = re.compile(r"\b(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32)(\.exe)?\b", re.I)
_USER_FOLDER = re.compile(r"\\(temp|appdata|users\\public|downloads)\\|%(temp|tmp|appdata|localappdata)%", re.I)
_RUNNABLE = re.compile(r"\.(exe|dll|scr|js|jse|vbs|vbe|hta|ps1|bat|cmd)\b", re.I)


def _risky(command: str) -> bool:
    """A first-stage shape: an interpreter with a risky command line, or a program in a user folder."""
    from .lnk import RISKY_ARGS
    if _ANY_INTERP.search(command) and RISKY_ARGS.search(command):
        return True
    return bool(_USER_FOLDER.search(command) and _RUNNABLE.search(command))


def findings(data: bytes) -> list:
    if len(data) > MAX_SIZE:
        return []
    text = decode(data)
    if text is None:
        return []
    out, seen = [], set()
    vals = values(text)
    # A backup export of a whole hive lists the computer's ordinary auto-start entries too; there,
    # only risky ones and the protection changes count.
    export = len({k for k, _, _ in vals}) > EXPORT_KEYS
    for key, name, data_ in vals:
        shown = f"{key}\\{name or '(default)'} = {data_[:160]}"
        for kpat, npat, what in AUTOSTART:
            if re.search(kpat, key) and (npat is None or re.fullmatch(npat, name)) and data_.strip():
                risky = _risky(data_)
                title = f"Registry file adds an auto-start entry ({what})"
                if risky:
                    title += " with a risky command"
                if (title, shown) not in seen:
                    seen.add((title, shown))
                    sev = 4 if risky else (1 if export else 3)
                    out.append(Finding("regfile", title, sev, shown + (" (in a large registry export)" if export
                                                                       and not risky else ""), group=GROUP))
                break
        if DEFENDER_OFF.search(key) and DEFENDER_OFF_VALUES.fullmatch(name) and data_.strip() == "1":
            out.append(Finding("regfile", "Registry file turns Windows Defender protection off", 4, shown,
                               group=GROUP + "-defender"))
        elif DEFENDER_EXCLUSIONS.search(key) and name:
            out.append(Finding("regfile", "Registry file adds a Windows Defender exclusion", 3, shown,
                               group=GROUP + "-defender"))
        elif UAC.search(key) and name in ("enablelua", "consentpromptbehavioradmin") and data_.strip() == "0":
            out.append(Finding("regfile", "Registry file turns off the Windows admin prompt (UAC)", 3, shown,
                               group=GROUP + "-uac"))
    out.sort(key=lambda f: -f.severity)
    return out[:MAX_FINDINGS]
