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

import html
import re

from .analysis import Finding

MAX_SIZE = 16 << 20
GROUP = "msc"
_APDS = re.compile(r"res://apds\.dll/redirect\.html", re.I)
_SCRIPT_URL = re.compile(r"(?:^|[>\"'=?&\s])(javascript|vbscript):", re.I)
_TASK = re.compile(r"<Task\b[^>]*\bType\s*=\s*\"CommandLine\".*?</Task>", re.I | re.S)
_COMMAND = re.compile(r"<CommandLine\b([^>]*)>(.*?)</CommandLine>|<CommandLine\b([^>]*)/>", re.I | re.S)
_ATTR = re.compile(r"(\w+)\s*=\s*\"([^\"]*)\"")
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
    head = data[:8192]
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        head = head.decode("utf-16", "replace").encode("utf-8", "replace")
    return b"<MMC_ConsoleFile" in head


def tasks(text: str) -> list:
    """(command, parameters) of each command-line task in the console."""
    out = []
    for task in _TASK.findall(text):
        task_attrs = {k.lower(): html.unescape(v) for k, v in _ATTR.findall(task[:task.index(">")])}
        for m in _COMMAND.finditer(task):
            attrs = {k.lower(): html.unescape(v) for k, v in _ATTR.findall(m.group(1) or m.group(3) or "")}
            if "command" not in attrs and task_attrs.get("command"):
                attrs["command"] = task_attrs["command"]
            inner = html.unescape(re.sub(r"<!\[CDATA\[|\]\]>", "", m.group(2) or "")).strip()
            command = attrs.get("command") or inner
            params = attrs.get("params") or attrs.get("parameters") or (inner if attrs.get("command") else "")
            out.append((command, params))
    return out


def findings(data: bytes) -> list:
    if len(data) > MAX_SIZE or not is_msc(data):
        return []
    text = decode(data)
    if text is None:
        return []
    from .lnk import RISKY_ARGS
    out = []
    plain = html.unescape(text)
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
