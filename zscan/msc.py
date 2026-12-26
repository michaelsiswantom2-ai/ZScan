"""Microsoft Management Console files (.msc) used to run code when opened.

An .msc file is an XML console description that mmc.exe opens with administrator tools at hand.
Attackers mail them (often renamed to look like a PDF) because one double-click runs code:

- GrimResource (2024): a string in the console's StringTable is a `res://apds.dll/redirect.html`
  link whose target is `javascript:`, a cross-site scripting flaw in an old Windows DLL that runs
  the script with MMC's rights.
- Taskpad tasks: a console can hold "tasks" that start a command line, which lures make the
  default view so the victim clicks "Open" and starts PowerShell or cmd.

This reads the XML as text and never opens the console. A `res://apds.dll` redirect or a
`javascript:` / `vbscript:` string is HIGH; a task that starts an interpreter is MED, and HIGH with a
risky command line (download, hidden window, encoded command). Any other console file is INFO.
"""
from __future__ import annotations

import re

from . import xmltags
from .analysis import Finding

MAX_SIZE = 16 << 20
GROUP = "msc"
_APDS = re.compile(r"res://apds\.dll/redirect\.html", re.I)
_SCRIPT_URL = re.compile(r"(?:^|[>\"'=?&\s])(javascript|vbscript):", re.I)
_INTERP = re.compile(r"(?:^|[\\/\s\"])(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|"
                     r"bitsadmin|certutil|curl|conhost|forfiles|schtasks)(?:\.exe)?\b", re.I)


def decode(data: bytes) -> str | None:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    return data.decode("utf-8-sig", "replace")


def is_msc(data: bytes) -> bool:
    return xmltags.root(data) == "mmc_consolefile"


def tasks(text: str) -> list:
    """(command, parameters) of each command-line task in the console."""
    out, task = [], {}
    for tag, attributes, inner in xmltags.walk(text, "Task|CommandLine", "type", "command", "params", "parameters"):
        if tag != "commandline":
            task = attributes                       # none if it ends here
        elif task.get("type", "").lower() == "commandline":
            named, inner = attributes.get("command") or task.get("command"), inner.strip()
            params = attributes.get("params") or attributes.get("parameters") or (inner if named else "")
            out.append((named or inner, params))
    return out


def findings(data: bytes) -> list:
    if len(data) > MAX_SIZE or not is_msc(data):
        return []
    text = decode(data)
    if text is None:
        return []
    from .lnk import RISKY_ARGS
    out = []
    plain = xmltags.unescape(text)
    m = _APDS.search(plain)
    if m:
        out.append(Finding("msc", "Console file uses the apds.dll redirect to run script (GrimResource)", 4,
                           plain[m.start():m.start() + 160].strip(), group=GROUP))
    else:
        m = _SCRIPT_URL.search(plain)
        if m:
            out.append(Finding("msc", f"Console file carries a {m.group(1).lower()}: link", 4,
                               plain[m.start():m.start() + 160].strip(), group=GROUP))
    for command, params in tasks(text):
        line = f"{command} {params}".strip()
        interp = _INTERP.search(" " + line)
        if not interp:
            continue
        risky = RISKY_ARGS.search(params) or RISKY_ARGS.search(command)
        out.append(Finding("msc", f"Console file has a task that starts {interp.group(1).lower()}"
                           + (" with a risky command line" if risky else ""), 4 if risky else 3,
                           line[:200], group=GROUP + "-task"))
    if not out:
        out.append(Finding("msc", "Microsoft Management Console file", 1,
                           "opens administrator tools; unusual as a download or mail attachment"))
    return out
