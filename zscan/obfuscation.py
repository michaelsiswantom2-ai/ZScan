"""Scripts that hide what they do: the obfuscation that first-stage droppers wear.

Mail-borne JavaScript, VBScript and PowerShell droppers are almost never readable: their strings
are rebuilt from character codes, their names are replaced by `_0x1a2b` identifiers, or their
keywords are broken up with PowerShell's backtick so text patterns don't match. Ordinary scripts
(and minified web libraries) do little of this, so heavy use of one trick is MED. All of these
share one group: a script counts as obfuscated once, however many tricks it uses.
"""
from __future__ import annotations

import re

from .analysis import Finding

OBFUSCATION = "obfuscation"
MAX_TEXT = 8 << 20

_OBF_IO = re.compile(rb"\b_0x[0-9a-f]{4,6}\b")
_FROMCHARCODE = re.compile(rb"fromCharCode\s*\(", re.I)
_CHR = re.compile(rb"\bChrW?\$?\s*\(\s*&?[hH]?[0-9a-fA-F]+\s*[-+*/]?", re.I)
_PS_CHAR = re.compile(rb"\[char\]\s*(?:\(\s*)?0?x?[0-9a-f]+", re.I)
_PS_TICKS = re.compile(rb"\b\w(?:`\w){2,}")              # i`e`x, N`e`w-O`b`ject
_PS_FORMAT = re.compile(rb"""["'](?:\{\d+\}){4,}["']\s*-f""", re.I)
_EVAL = re.compile(rb"\beval\s*\(|\bFunction\s*\(|(?i:\b(executeglobal|execute|iex|invoke-expression)\b)")


def findings(data: bytes) -> list:
    text = data[:MAX_TEXT]
    out = []
    names = set(_OBF_IO.findall(text))
    if len(names) >= 20:
        out.append(("JavaScript obfuscated with _0x names (javascript-obfuscator style)",
                    f"{len(names)} distinct _0x names"))
    n = len(_FROMCHARCODE.findall(text))
    # Big libraries (TypeScript, pdf.js, bundled CLIs) call it dozens of times in megabytes of code;
    # a dropper does it throughout a small file. So count density too: one per 2 KiB or more.
    if n >= 30 and n * 2048 >= len(text) and _EVAL.search(text):
        out.append(("Script rebuilds its code from character codes and runs it", f"{n} fromCharCode calls"))
    n = len(_CHR.findall(text))
    if n >= 50:
        out.append(("Script builds its strings from Chr() character codes", f"{n} Chr() calls"))
    n = len(_PS_CHAR.findall(text))
    if n >= 30:
        out.append(("PowerShell builds its strings from [char] codes", f"{n} [char] casts"))
    ticks = _PS_TICKS.findall(text)
    if len(ticks) >= 5:
        shown = ", ".join(sorted({t.decode("latin-1") for t in ticks})[:4])
        out.append(("PowerShell keywords broken up with backticks", f"{len(ticks)}, e.g. {shown}"))
    n = len(_PS_FORMAT.findall(text))
    if n >= 3:
        out.append(("PowerShell strings reassembled with -f format pieces", f"{n} format strings"))
    return [Finding(OBFUSCATION, title, 3, detail, group=OBFUSCATION) for title, detail in out]
