"""Read the files bundled into a PyInstaller program, in memory, without running anything.

A PyInstaller one-file program (Windows .exe or Linux ELF) is a small loader followed by an
archive ("CArchive"): the Python runtime, the program's own scripts, its modules (zipped together
in a "PYZ" archive) and data files, each zlib-compressed. Malware written in Python is often
shipped this way, and the loader itself is the same for every such program, so what matters is
inside. Layout, from PyInstaller's own reader (PyInstaller/archive/readers.py):

- cookie at the very end of the CArchive: b"MEI\\014\\013\\012\\013\\016", then big-endian
  package length, TOC offset, TOC length, Python version (and, since PyInstaller 2.1,
  64 bytes naming the Python library);
- TOC entries: entry size, data offset, compressed length, uncompressed length,
  compression flag, type code, then the NUL-padded name;
- a PYZ member: b"PYZ\\0", the 4-byte .pyc magic, the TOC offset, then zlib-compressed
  marshalled code objects; the TOC is a marshalled list (or dict) of
  name -> (type, offset, length).

The PYZ table of contents is read with a small parser of our own that understands only the
plain values it holds, because Python's own `marshal` module must not be given hostile data.
"""
from __future__ import annotations

import struct
import zlib
from typing import Iterator

from .archives import Budget, Member

MAGIC = b"MEI\014\013\012\013\016"
COOKIE = struct.Struct("!8sIIii")          # + 64-byte library name since PyInstaller 2.1
COOKIE_LIB = 64
ENTRY = struct.Struct("!IIIIBc")
PYZ_MAGIC = b"PYZ\0"
TAIL_LOOK = 1 << 20      # the cookie sits at the end of the archive; look this far back for it
MAX_TOC = 16 << 20

# CArchive type codes: what each member is, for its display name.
KINDS = {b"b": "binary", b"z": "PYZ", b"Z": "PYZ", b"m": "module", b"M": "package", b"s": "script",
         b"x": "data", b"d": "dependency", b"l": "splash", b"n": "symlink", b"o": "option"}


class Archive:
    def __init__(self, start: int, end: int, toc: list, pyver: int):
        self.start, self.end, self.toc, self.pyver = start, end, toc, pyver


def find(data: bytes) -> Archive | None:
    """The PyInstaller archive in a program, or None. Checks that every offset stays in the file."""
    base = max(0, len(data) - TAIL_LOOK)
    at = data.rfind(MAGIC, base)
    while at >= 0:
        arc = _parse_at(data, at)
        if arc is not None:
            return arc
        at = data.rfind(MAGIC, base, at)
    return None


def _parse_at(data: bytes, at: int) -> Archive | None:
    if at + COOKIE.size > len(data):
        return None
    _, pkg_len, toc_off, toc_len, pyver = COOKIE.unpack_from(data, at)
    # Since 2.1 the cookie carries the library name too; older archives end with the short cookie.
    for cookie_len in (COOKIE.size + COOKIE_LIB, COOKIE.size):
        end = at + cookie_len
        start = end - pkg_len
        if end > len(data) or start < 0 or not 0 < toc_len <= MAX_TOC:
            continue
        if not start + toc_off + toc_len <= at:
            continue
        toc = _read_toc(data, start + toc_off, toc_len, start, at)
        if toc is not None:
            return Archive(start, end, toc, pyver)
    return None


def _read_toc(data: bytes, pos: int, length: int, start: int, limit: int) -> list | None:
    toc, end = [], pos + length
    while pos < end:
        if pos + ENTRY.size > end:
            return None
        size, off, clen, ulen, flag, code = ENTRY.unpack_from(data, pos)
        if size < ENTRY.size or pos + size > end:
            return None
        name = data[pos + ENTRY.size:pos + size].rstrip(b"\0").decode("utf-8", "replace")
        if start + off + clen > limit or flag not in (0, 1, 2):
            return None
        toc.append((name, start + off, clen, ulen, flag, code))
        pos += size
    return toc or None


def members(data: bytes, arc: Archive, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    toc = arc.toc
    if len(toc) > lim.max_members:
        yield Member("", note=f"only the first {lim.max_members} of {len(toc)} bundled files scanned")
        toc = toc[:lim.max_members]
    for name, off, clen, ulen, flag, code in toc:
        if code in (b"o", b"d", b"n"):      # run-time options, dependency and symlink records: no file
            continue
        shown = name + (".pyc" if code in (b"m", b"M", b"s") and not name.endswith((".py", ".pyc")) else "")
        if flag == 2:
            yield Member(shown, encrypted=True, note="encrypted by PyInstaller")
            continue
        size = ulen if flag else clen
        if size > lim.max_member_bytes:
            yield Member(shown, note=f"larger than {lim.max_member_bytes // 2**20} MiB, skipped")
            continue
        if not budget.take(size):
            yield Member(shown, note="archive size budget used up, skipped")
            continue
        raw = data[off:off + clen]
        try:
            body = _inflate(raw, size) if flag else raw
        except zlib.error as e:
            yield Member(shown, note=f"damaged: {e}")
            continue
        if code in (b"z", b"Z") and body[:4] == PYZ_MAGIC:
            yield from pyz_members(body, shown, budget)
        else:
            yield Member(shown, data=body)


def _inflate(raw: bytes, limit: int) -> bytes:
    d = zlib.decompressobj()
    out = d.decompress(raw, limit + 1)
    if len(out) > limit:
        raise zlib.error("expands to more than it says")
    return out


def pyz_members(pyz: bytes, outer: str, budget: Budget) -> Iterator[Member]:
    """The modules zipped into a PYZ archive, as `outer/module.name.pyc` members."""
    lim = budget.limits
    if len(pyz) < 12:
        yield Member(outer, note="PYZ archive too short")
        return
    (toc_off,) = struct.unpack_from("!i", pyz, 8)
    try:
        toc = SafeUnmarshal(pyz, toc_off).load()
    except (ValueError, IndexError, TypeError, RecursionError) as e:
        yield Member(outer, note=f"PYZ table of contents unreadable ({e}): its modules were not scanned")
        return
    items = list(toc.items()) if isinstance(toc, dict) else toc
    if not isinstance(items, (list, tuple)):
        yield Member(outer, note="PYZ table of contents unreadable: its modules were not scanned")
        return
    if len(items) > lim.max_members:
        yield Member("", note=f"only the first {lim.max_members} of {len(items)} modules scanned")
        items = items[:lim.max_members]
    for item in items:
        try:
            name, (typ, off, length) = item
            name, off, length = str(name), int(off), int(length)
        except (TypeError, ValueError):
            yield Member(outer, note="PYZ table of contents entry not understood")
            continue
        if length == 0 or typ == 3:     # PEP 420 namespace packages carry no data
            continue
        shown = f"{outer}/{name}.pyc"
        if not (12 <= off and off + length <= len(pyz)):
            yield Member(shown, note="points outside the PYZ archive")
            continue
        if not budget.take(length):
            yield Member(shown, note="archive size budget used up, skipped")
            continue
        try:
            # Encrypted PYZ entries (PyInstaller < 6 with --key) are not zlib streams.
            yield Member(shown, data=_inflate(pyz[off:off + length], lim.max_member_bytes))
        except zlib.error:
            yield Member(shown, encrypted=True, note="not a zlib stream (encrypted with --key?)")


class SafeUnmarshal:
    """Reads the subset of Python's marshal format a PYZ table of contents uses: lists, tuples,
    dicts, strings, bytes, ints, None/True/False, and back-references. Anything else (code
    objects above all) is refused, so a hostile file cannot make it build arbitrary objects."""

    MAX_ITEMS = 1 << 20
    MAX_DEPTH = 16

    def __init__(self, data: bytes, pos: int):
        if not 0 <= pos < len(data):
            raise ValueError("offset outside the archive")
        self.data, self.pos, self.refs, self.count = data, pos, [], 0

    def load(self):
        return self._value(0)

    def _take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("truncated")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def _u32(self) -> int:
        return struct.unpack("<I", self._take(4))[0]

    def _value(self, depth: int):
        if depth > self.MAX_DEPTH:
            raise ValueError("nested too deep")
        self.count += 1
        if self.count > self.MAX_ITEMS:
            raise ValueError("too many values")
        b = self._take(1)[0]
        flag, t = b & 0x80, chr(b & 0x7F)
        slot = None
        if flag and t in "[({)":
            slot = len(self.refs)
            self.refs.append(None)       # filled in once built; containers may not refer to themselves
        if t == "N":
            v = None
        elif t == "T":
            v = True
        elif t == "F":
            v = False
        elif t == "i":
            v = struct.unpack("<i", self._take(4))[0]
        elif t in "zZ":
            v = self._take(self._take(1)[0]).decode("latin-1")
        elif t in "aAut":
            n = self._u32()
            v = self._take(n).decode("utf-8" if t in "ut" else "latin-1", "replace")
        elif t == "s":
            v = self._take(self._u32())
        elif t in "[(":
            n = self._u32()
            if n > self.MAX_ITEMS:
                raise ValueError("too many items")
            v = [self._value(depth + 1) for _ in range(n)]
        elif t == ")":
            v = [self._value(depth + 1) for _ in range(self._take(1)[0])]
        elif t == "{":
            v = {}
            while True:
                if self.data[self.pos:self.pos + 1] == b"0":
                    self.pos += 1
                    break
                k = self._value(depth + 1)
                if isinstance(k, list):
                    k = tuple(k)
                v[k] = self._value(depth + 1)
        elif t == "r":
            i = self._u32()
            if i >= len(self.refs) or self.refs[i] is None:
                raise ValueError("bad back-reference")
            return self.refs[i]
        else:
            raise ValueError(f"unexpected marshal type {t!r}")
        if slot is not None:
            self.refs[slot] = v
        elif flag:
            self.refs.append(v)
        return v
