"""Windows Script Components (.sct, .wsc): scriptlets that regsvr32 or GetObject("script:") run.

A scriptlet is a small XML file with JScript or VBScript inside. `regsvr32 /s /n /u /i:URL
scrobj.dll` fetches one from a web server and runs its registration script ("Squiblydoo"), which
signed Windows programs do on the attacker's behalf, so it is a long-standing way to run code past
application allow-listing. Legitimate scriptlets are rare outside old admin tooling.

A scriptlet (`<scriptlet>` or `<component>` with a `<script>` inside) is LOW. One whose script
starts programs or downloads (WScript.Shell Run/Exec, Shell.Application ShellExecute, XMLHTTP,
ADODB.Stream, a PowerShell command) is HIGH. The script is also handed back to the scanner as a
member, so the usual script checks and rules see it on its own.
"""
from __future__ import annotations

import re

from . import xmltags
from .analysis import Finding

MAX_SIZE = 4 << 20
ROOTS = ("scriptlet", "component", "package")
_SCRIPT = re.compile(r"<(?:[\w-]+:)?script(?=[\s/>])", re.I)
_SCRIPT_END = re.compile(r"</(?:[\w-]+:)?script\s*>", re.I)
_SECTION = re.compile(r"\s*<!\[CDATA\[")
_LANG = re.compile(r"language\s*=\s*[\"']?(jscript|javascript|vbscript)", re.I)
_RISKY = re.compile(r"wscript\.shell|shell\.application|\.(run|exec|shellexecute)\s*\(|msxml2\.(server)?xmlhttp|"
                    r"winhttp\.winhttprequest|adodb\.stream|powershell|cmd(\.exe)?\s*/c|scripting\.filesystemobject"
                    r"[\s\S]{0,400}\.(createtextfile|copyfile)", re.I)


def is_scriptlet(data: bytes) -> bool:
    """The file must start with the XML declaration or the root element (after comments), as scrobj.dll needs."""
    return b"<script" in data[:MAX_SIZE].lower() and xmltags.root(data) in ROOTS


def scripts(data: bytes) -> list:
    """(language, code) of each script block. Without an XML declaration the code may hold "<" and "&" as they are, so
    a block goes on to where it is closed, or to the end."""
    text = data.decode("utf-8", "replace")
    out, at = [], 0
    while (m := _SCRIPT.search(text, at)) and (at := text.find(">", m.end()) + 1):
        attributes = text[m.end():at - 1]
        if attributes.endswith("/"):
            continue
        section = _SECTION.match(text, at)
        if section:
            end = text.find("]]>", section.end())
            code = text[section.end():end if end >= 0 else None]
        else:
            m = _SCRIPT_END.search(text, at)
            end = m.start() if m else -1
            code = xmltags.unescape(text[at:end if m else None])
        lang = _LANG.search(attributes)
        out.append(("vbscript" if lang and lang.group(1).lower() == "vbscript" else "jscript", code))
        if end < 0:
            break
        at = end
    return out


def findings(data: bytes, found: list) -> list:
    if not found:
        return []
    code = "\n".join(c for _, c in found)
    m = _RISKY.search(code)
    registration = re.search(rb"<registration\b", data[:MAX_SIZE], re.I)
    what = "Windows Script Component (scriptlet)" + (" with a registration script" if registration else "")
    if m:
        return [Finding("scriptlet", f"{what} that starts programs or downloads", 4,
                        f"uses {m.group(0)[:60]}; regsvr32 or GetObject(\"script:\") runs it", group="scriptlet")]
    return [Finding("scriptlet", what, 2, f"{len(found)} script block(s); each is scanned as a member",
                    group="scriptlet")]


def member_name(i: int, lang: str) -> str:
    return f"script-{i}.{'vbs' if lang == 'vbscript' else 'js'}"
