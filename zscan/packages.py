"""Code packages that run something when installed or imported: npm install scripts, Python
setup.py files and .pth start-up files.

Malicious packages on npm and PyPI rarely carry a program; they carry a line that downloads one or
runs hidden code at install time (`postinstall` in package.json, top-level code in setup.py), or a
`.pth` file in site-packages whose `import` line Python runs at every start. These checks read the
text only:

- package.json: a preinstall/install/postinstall script that downloads and runs something
  (`curl ... | sh`, `iwr ... | iex`, `node -e` fetching a URL, `powershell -enc`) is HIGH; one that
  only downloads, or runs inline `node -e` / `python -c` code that evals, decodes or starts
  processes, is MED. Ordinary
  hooks (`node-gyp rebuild`, `husky install`, `prebuild-install`, core-js's `node -e "require(...)"`)
  stay quiet.
- setup.py and .pth: `exec`/`eval` of decoded data (base64, zlib, marshal, hex) or code that
  downloads and then runs something is HIGH. A .pth start-up line that starts a process, opens a
  network connection or calls exec/eval is MED: the handful of legitimate ones only adjust imports.
"""
from __future__ import annotations

import json
import re

from .analysis import Finding
from .search import behind

MAX_SIZE = 1 << 20
GROUP = "package"
INSTALL_HOOKS = ("preinstall", "install", "postinstall")

_DOWNLOAD = re.compile(r"\b(curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|bitsadmin|Start-BitsTransfer)\b|"
                       r"https?://", re.I)
_CERTUTIL, _URLCACHE = re.compile(r"\bcertutil\b", re.I), re.compile(r"-urlcache\b", re.I)
_RUN_FETCHED = re.compile(r"\|\s*(sudo\s+)?(sh|bash|zsh|dash|node|python3?|perl|iex|Invoke-Expression)\b|"
                          r"\bchmod\s+\+?[0-7]*x|\b(iex|Invoke-Expression)\b|&&\s*\./|;\s*\./|"
                          r"\bstart(-process)?\b\s+\S+\.(exe|bat|cmd|ps1|vbs|js)\b", re.I)
_POWERSHELL = re.compile(r"\b(powershell|pwsh)\b", re.I)
_ENCODED = re.compile(r"\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{16,}", re.I)
_INLINE = re.compile(r"\b(node|nodejs)\s+(-e|--eval|-p|--print)\b|\bpython[0-9.]*\s+-c\b|"
                     r"\b(base64\s+(-d|--decode)|atob\(|frombase64string)", re.I)
_BUFFER, _BASE64 = re.compile(r"\bBuffer\.from\(", re.I), re.compile("base64", re.I)
_DECODE_BASE64, _TO_SHELL = re.compile(r"base64\s+(-d|--decode)", re.I), re.compile(r"\|\s*(sh|bash|node|python3?)\b", re.I)

# Inline code that only requires a local file (core-js: node -e "try{require('./postinstall')}catch(e){}") is fine.
_INLINE_RISKY = re.compile(r"\b(eval|Function)\s*\(|child_process|execSync|spawn\(|base64|fromCharCode|\\x[0-9a-f]{2}",
                           re.I)

_DECODE = r"(b64decode|b32decode|b85decode|a85decode|decodebytes|decompress|marshal\.loads|fromhex|unhexlify|" \
          r"codecs\.decode|zlib|bz2|lzma)"
_EXEC_DECODED = re.compile(r"\b(exec|eval)\s*\((?:(?!\n\n).){0,300}?" + _DECODE, re.S)
_PY_DOWNLOAD = re.compile(r"\burlopen\b|\burlretrieve\b|\brequests\.(get|post)\b|\bhttpx\.(get|post)\b|"
                          r"\bsocket\.(socket|create_connection)\b|\bhttp\.client\b|\bcurl\b|\bwget\b")
_PY_RUN = re.compile(r"\bsubprocess\b|\bos\.(system|popen|startfile|exec\w*|spawn\w*)\b|\bPopen\b|"
                     r"\b(exec|eval)\s*\(|\bctypes\b")


def _hook_finding(hook: str, command: str) -> Finding | None:
    shown = f"{hook}: {command[:200]}"
    downloads = _DOWNLOAD.search(command) or behind(_CERTUTIL, "|&;", _URLCACHE, command)
    inline = _INLINE.search(command) or behind(_BUFFER, ")", _BASE64, command)
    if behind(_POWERSHELL, "\n", _ENCODED, command) or (downloads and _RUN_FETCHED.search(command)):
        return Finding("package", "npm package downloads and runs code when installed", 4, shown, group=GROUP)
    if behind(_DECODE_BASE64, "|", _TO_SHELL, command):
        return Finding("package", "npm package runs hidden code when installed", 4, shown, group=GROUP)
    if inline and downloads:
        return Finding("package", "npm package downloads and runs code when installed", 4, shown, group=GROUP)
    if downloads:
        return Finding("package", "npm package downloads something when installed", 3, shown, group=GROUP)
    if inline and _INLINE_RISKY.search(command):
        return Finding("package", "npm package runs hidden inline code when installed", 3, shown, group=GROUP)
    return None


_JSON_TOKEN = re.compile(r"[\[\]{}\"]")
_JSON_IN_STRING = re.compile(r"\\.|\"", re.S)


def _json(text: str) -> object:
    """JSON as npm reads it: a number can have any number of digits, and lists can be nested in one another without end.
    Python refuses more than 4,300 digits and some 1,000 levels."""
    try:
        return json.loads(text, parse_int=float)
    except RecursionError:
        pass
    except ValueError:
        return None
    out, level, begin, at = [], 0, 0, 0             # without what is nested more than ten levels deep
    while m := _JSON_TOKEN.search(text, at):
        at = m.end()
        if m.group(0) == '"':
            while (m := _JSON_IN_STRING.search(text, at)) and m.group(0) != '"':
                at = m.end()
            at = m.end() if m else len(text)
        elif m.group(0) in "[{":
            level += 1
            if level == 11:
                out.append(text[begin:m.start()] + "0")
        else:
            begin = at if level == 11 else begin
            level -= 1
    try:
        return json.loads("".join(out) + text[begin:], parse_int=float)
    except ValueError:
        return None


def package_json_findings(data: bytes) -> list:
    text = data.decode("utf-8-sig", "replace")
    if not text.lstrip().startswith("{"):
        return []
    doc = _json(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("scripts"), dict) or "name" not in doc:
        return []
    out = []
    for hook in INSTALL_HOOKS:
        command = doc["scripts"].get(hook)
        if isinstance(command, str):
            f = _hook_finding(hook, command)
            if f:
                out.append(f)
    out.sort(key=lambda f: -f.severity)
    return out[:1]


def _python_text(data: bytes) -> str | None:
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8-sig", "replace")


def _shown(text: str, m: re.Match) -> str:
    line_start = text.rfind("\n", 0, m.start()) + 1
    return " ".join(text[line_start:line_start + 200].split())


def setup_py_findings(data: bytes) -> list:
    text = _python_text(data)
    if not text or not re.search(r"\b(setup|setuptools|distutils)\b", text):
        return []
    m = _EXEC_DECODED.search(text)
    if m:
        return [Finding("package", "Python setup.py runs hidden code when installed", 4, _shown(text, m), group=GROUP)]
    d, r = _PY_DOWNLOAD.search(text), _PY_RUN.search(text)
    if d and r:
        return [Finding("package", "Python setup.py downloads and runs something when installed", 4,
                        f"{_shown(text, d)} ... {_shown(text, r)}"[:300], group=GROUP)]
    return []


def pth_findings(data: bytes) -> list:
    text = _python_text(data)
    if not text:
        return []
    code = "\n".join(line for line in text.splitlines() if re.match(r"import[ \t]", line))
    if not code:
        return []
    m = _EXEC_DECODED.search(code)
    if m:
        return [Finding("package", "Python start-up file (.pth) runs hidden code at every Python start", 4,
                        _shown(code, m), group=GROUP)]
    d, r = _PY_DOWNLOAD.search(code), _PY_RUN.search(code)
    if d and r:
        return [Finding("package", "Python start-up file (.pth) downloads and runs something at every Python start",
                        4, f"{_shown(code, d)}"[:300], group=GROUP)]
    if d or r:
        hit = d or r
        return [Finding("package", "Python start-up file (.pth) runs code that starts processes or connects out", 3,
                        _shown(code, hit), group=GROUP)]
    return []


def findings(path: str, data: bytes) -> list:
    if len(data) > MAX_SIZE:
        return []
    name = path.replace("\\", "/").rsplit("!", 1)[-1].rsplit("/", 1)[-1].lower()
    if name == "package.json":
        return package_json_findings(data)
    if name == "setup.py":
        return setup_py_findings(data)
    if name.endswith(".pth"):
        return pth_findings(data)
    return []
