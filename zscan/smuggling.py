"""HTML smuggling: web pages and SVG images that build a file in the browser and save it.

Mail filters and web proxies see only a web page; the program, zip or disk image it delivers is
assembled by script inside the browser from a long base64 string (or a few pieces of one) and
handed to the user as a download. The page itself looks like nothing. This finds base64 blobs in
pages with script, decodes them, and when one turns out to be a program, archive, disk image,
Office or PDF file, hands it to the scanner as a member (`page.html!smuggled-1.zip`). Nothing is
run; the script is only searched as text.
"""
from __future__ import annotations

import base64
import binascii
import re

from .analysis import Finding, detect_type

MIN_BLOB = 2048                  # base64 characters: smaller strings are icons, fonts and the like
MAX_BLOBS = 20
MAX_DECODED = 64 << 20
# Pieces of one string glued together in script: "AAAA" + "BBBB", or 'AAAA'+\n'BBBB'.
_GLUE = re.compile(rb"""["'`]\s*\+\s*["'`]""")
_B64 = re.compile(rb"[A-Za-z0-9+/]{%d,}={0,2}" % MIN_BLOB)
_SAVE = re.compile(rb"msSaveOrOpenBlob|msSaveBlob|createObjectURL|\.download\s*=|\bdownload\s*:|"
                   rb"saveAs\s*\(|data:application/(octet-stream|zip|x-)", re.I)
_DECODE = re.compile(rb"\batob\s*\(|new\s+Blob\s*\(|Uint8Array|base64", re.I)
# What makes a decoded blob worth delivering this way.
DELIVERED = {"pe": "program", "dos": "program", "elf": "program", "zip": "zip archive", "rar": "RAR archive",
             "7z": "7-Zip archive", "iso": "disk image", "udf": "disk image", "cab": "cabinet",
             "gzip": "gzip archive", "ole": "Office or installer file", "lnk": "shortcut",
             "onenote": "OneNote file", "pdf": "PDF", "rtf": "RTF document", "xz": "xz archive"}
EXT = {"pe": "exe", "dos": "exe", "ole": "bin", "onenote": "one", "udf": "img"}


def has_script(data: bytes) -> bool:
    head = data[:1 << 20].lower()
    return b"<script" in head or b"<svg" in head and b"script" in head


def payloads(data: bytes) -> list:
    """(kind, decoded bytes) of base64 blobs in the page that decode to a deliverable file."""
    text = _GLUE.sub(b"", data) if b"+" in data else data
    out = []
    for m in _B64.finditer(text):
        blob = m.group(0)
        blob = blob[:len(blob) - len(blob) % 4] if not blob.endswith(b"=") else blob
        try:
            raw = base64.b64decode(blob[: MAX_DECODED * 4 // 3])
        except (binascii.Error, ValueError):
            continue
        kind = detect_type(raw)
        if kind in DELIVERED:
            out.append((kind, raw))
            if len(out) >= MAX_BLOBS:
                break
    return out


def findings(data: bytes, found: list) -> list:
    if not found:
        return []
    kinds = sorted({DELIVERED[k] for k, _ in found})
    saves = bool(_SAVE.search(data)) and bool(_DECODE.search(data))
    if saves:
        return [Finding("smuggling", "Web page builds a file in the browser and saves it (HTML smuggling)", 4,
                        f"carries {len(found)} encoded {', '.join(kinds)}; each is scanned as a member")]
    return [Finding("smuggling", "Web page carries an encoded file", 2,
                    f"{len(found)} base64 {', '.join(kinds)}; each is scanned as a member")]


def member_name(i: int, kind: str) -> str:
    return f"smuggled-{i}.{EXT.get(kind, kind)}"
