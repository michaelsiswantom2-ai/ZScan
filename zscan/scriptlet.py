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

import html
import re

from .analysis import Finding

MAX_SIZE = 4 << 20
# The file must start with the XML declaration or the root element (after comments), as scrobj.dll needs.
_ROOT = re.compile(rb"\A(\xef\xbb\xbf)?\s*(<\?xml[^>]*\?>\s*)?(<!--.*?-->\s*)*<(scriptlet|component|package)\b",
                   re.I | re.S)
_SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.I | re.S)
_LANG = re.compile(r"language\s*=\s*[\"']?(jscript|javascript|vbscript)", re.I)
_RISKY = re.compile(r"wscript\.shell|shell\.application|\.(run|exec|shellexecute)\s*\(|msxml2\.(server)?xmlhttp|"
                    r"winhttp\.winhttprequest|adodb\.stream|powershell|cmd(\.exe)?\s*/c|scripting\.filesystemobject"
                    r"[\s\S]{0,400}\.(createtextfile|copyfile)", re.I)


def is_scriptlet(data: bytes) -> bool:
    head = data[:4096]
    return bool(_ROOT.match(head)) and b"<script" in data[:MAX_SIZE].lower()


def scripts(data: bytes) -> list:
    """(language, code) of each script block."""
    text = data.decode("utf-8", "replace")
    out = []
    for attrs, body in _SCRIPT.findall(text):
        body = re.sub(r"^\s*<!\[CDATA\[|\]\]>\s*$", "", body.strip())
        m = _LANG.search(attrs)
        lang = "vbscript" if m and m.group(1).lower() == "vbscript" else "jscript"
        out.append((lang, html.unescape(body) if "<![CDATA[" not in body else body))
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
