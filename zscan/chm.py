"""Compiled HTML Help (.chm) files: what they contain.

A CHM file is a small archive of web pages that Windows' help viewer opens with full rights to
run scripts and ActiveX, so it is an old and still-used way to deliver malware by mail (with a
shortcut object that starts PowerShell or mshta). Layout from the unofficial ITSF/ITSP/PMGL
documentation (as used by chmlib and 7-Zip): a header, a directory of chunks listing each file
with its section, offset and length, and the content. Section 0 is stored as is and is scanned
here; section 1 is LZX-compressed, which ZScan doesn't unpack, so those files are listed by name
and the file is reported as not fully scanned.
"""
from __future__ import annotations

import re
import struct
from typing import Iterator

from .analysis import Finding
from .archives import Budget, Member

MAGIC = b"ITSF"
RISKY_NAMES = re.compile(r"\.(exe|dll|scr|com|ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd|lnk|jar|msi)$", re.I)
MAX_CHUNKS = 4096


class ChmError(Exception):
    pass


def _encint(buf: bytes, pos: int) -> tuple[int, int]:
    value = 0
    for _ in range(10):
        if pos >= len(buf):
            raise ChmError("directory entry ends early")
        b = buf[pos]
        pos += 1
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            return value, pos
    raise ChmError("number too long")


def listing(data: bytes) -> tuple[list, int]:
    """[(name, section, offset, length)] and the offset of the content section."""
    if not data.startswith(MAGIC) or len(data) < 0x58:
        raise ChmError("not a CHM file")
    version, header_len = struct.unpack_from("<II", data, 4)
    dir_off, dir_len = struct.unpack_from("<QQ", data, 0x48)
    content = struct.unpack_from("<Q", data, 0x58)[0] if version >= 3 and header_len >= 0x60 else dir_off + dir_len
    if data[dir_off:dir_off + 4] != b"ITSP":
        raise ChmError("directory header missing")
    itsp_len, _, chunk_size = struct.unpack_from("<III", data, dir_off + 8)
    first, last = struct.unpack_from("<ii", data, dir_off + 32)
    chunks = struct.unpack_from("<I", data, dir_off + 44)[0]
    if not 0x14 < chunk_size <= 1 << 20 or chunks > MAX_CHUNKS:
        raise ChmError("implausible directory")
    base = dir_off + itsp_len
    out = []
    for i in range(min(chunks, MAX_CHUNKS)):
        c = data[base + i * chunk_size:base + (i + 1) * chunk_size]
        if c[:4] != b"PMGL":
            continue                    # index chunks (PMGI) repeat names; skip them
        free = struct.unpack_from("<I", c, 4)[0]
        pos, end = 0x14, max(0x14, chunk_size - free)
        while pos < end:
            n, pos = _encint(c, pos)
            name = c[pos:pos + n].decode("utf-8", "replace")
            pos += n
            section, pos = _encint(c, pos)
            offset, pos = _encint(c, pos)
            length, pos = _encint(c, pos)
            out.append((name, section, offset, length))
    return out, content


def _is_file(name: str) -> bool:
    return name.startswith("/") and not name.endswith("/") and not name.startswith(("/#", "/$"))


def members(data: bytes, budget: Budget) -> Iterator[Member]:
    try:
        entries, content = listing(data)
    except (ChmError, struct.error) as e:
        yield Member("", note=f"unreadable CHM file: {e}")
        return
    files = [e for e in entries if _is_file(e[0])]
    packed = [e for e in files if e[1] != 0]
    if packed:
        yield Member("", note=f"{len(packed)} file(s) LZX-compressed: listed by name, not unpacked")
    lim = budget.limits
    for name, section, offset, length in files[:lim.max_members]:
        shown = name.lstrip("/")
        if section != 0:
            yield Member(shown)
            continue
        if length > lim.max_member_bytes or not budget.take(length):
            yield Member(shown, note="too large or archive size budget used up, skipped")
            continue
        start = content + offset
        if start + length > len(data):
            yield Member(shown, note="its data lies past the end of the file")
            continue
        yield Member(shown, data=data[start:start + length])


def chm_findings(data: bytes) -> list:
    try:
        entries, _ = listing(data)
    except (ChmError, struct.error):
        return []
    risky = [e[0].lstrip("/") for e in entries if _is_file(e[0]) and RISKY_NAMES.search(e[0])]
    out = [Finding("chm", "Compiled HTML Help file (can run scripts when opened)", 1,
                   f"{sum(_is_file(e[0]) for e in entries)} files")]
    if risky:
        out.append(Finding("chm", "Help file carries programs or scripts", 4, ", ".join(risky[:5])))
    return out
