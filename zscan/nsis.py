"""Read the files inside an NSIS installer, in memory, without running anything.

NSIS (Nullsoft Scriptable Install System) installers are a small stub program followed by a
data block: a "first header" (flags, 0xDEADBEEF, "NullsoftInst", the sizes of the script header
and of the whole block), then the compiled install script and the files it extracts. Malware is
often shipped as an NSIS installer, and the stub is the same for every one of them, so what
matters is the files inside. Layout from NSIS's own fileform.h:

- non-solid: a sequence of blocks, each a 4-byte length (top bit: compressed) and its bytes,
  each block compressed on its own; the first block is the script header;
- solid: one compressed stream holding the same length-prefixed blocks, uncompressed;
- compression is zlib (raw deflate), LZMA (a props byte, a 4-byte dictionary size, raw LZMA1
  data, sometimes after a byte that says whether the x86 BCJ filter was used) or NSIS's own
  bzip2 variant, which ZScan doesn't read (the installer is then listed as not fully scanned).

File names come from the script: each "extract file" instruction names a string and the offset
of the file's block. Blocks no instruction names (the uninstaller, icons) are still scanned.
Nothing is ever run and the script is not interpreted beyond reading those names.
"""
from __future__ import annotations

import lzma
import struct
import zlib
from typing import Iterator

from .archives import Budget, Member

SIG = b"\xef\xbe\xad\xdeNullsoftInst"
FIRST_HEADER = struct.Struct("<I16sII")     # flags, signature, header size, size of all of it
COMPRESSED = 0x80000000
EW_CREATEDIR, EW_EXTRACTFILE = 11, 20       # SetOutPath is CreateDir with its second param set
ENTRY_SIZE = 28                             # which + 6 params
NB_ENTRIES, NB_STRINGS = 2, 3
MAX_HEADER = 64 << 20
# NSIS 3 variables by index, after $0-$9 and $R0-$R9.
VARS = ["CMDLINE", "INSTDIR", "OUTDIR", "EXEDIR", "LANGUAGE", "TEMP", "PLUGINSDIR", "EXEPATH",
        "EXEFILE", "HWNDPARENT", "_CLICK", "_OUTDIR"]


class NsisError(Exception):
    pass


class Installer:
    def __init__(self, start: int, end: int, header_size: int):
        self.start, self.end, self.header_size = start, end, header_size


def find(data: bytes, near: int = 0) -> Installer | None:
    """The NSIS data block in a program, or None. `near` is where the signature was seen."""
    at = data.find(SIG, max(0, near - 4))
    while at >= 4:
        fh = at - 4
        _flags, _sig, header_size, size = FIRST_HEADER.unpack_from(data, fh)
        if 0 < header_size <= MAX_HEADER and FIRST_HEADER.size < size <= len(data) - fh:
            return Installer(fh, fh + size, header_size)
        at = data.find(SIG, at + 1)
    return None


# ---------------------------------------------------------------- decompression

def _lzma_filters(raw: bytes):
    """LZMA filters for a stream starting at raw, and how many bytes of it were the setup."""
    skip, x86 = 0, False
    if raw[:1] in (b"\0", b"\1") and raw[1:2] == b"\x5d":
        skip, x86 = 1, raw[0] == 1
    if raw[skip:skip + 1] != b"\x5d" or len(raw) < skip + 5:
        return None
    props = raw[skip]
    dict_size = struct.unpack_from("<I", raw, skip + 1)[0]
    if not 1 << 12 <= dict_size <= 1 << 30:
        return None
    lc, rest = props % 9, props // 9
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": lc, "lp": rest % 5, "pb": rest // 5}]
    if x86:
        filters.insert(0, {"id": lzma.FILTER_X86})
    return filters, skip + 5


class Stream:
    """Reads a compressed stream a piece at a time, never more than asked for."""

    def __init__(self, raw: bytes, method: str):
        self.method = method
        if method == "lzma":
            setup = _lzma_filters(raw)
            if setup is None:
                raise NsisError("not an LZMA stream")
            filters, skip = setup
            self.d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
            self.pending = raw[skip:]
        elif method == "zlib":
            self.d = zlib.decompressobj(-15)
            self.pending = raw
        else:
            raise NsisError(f"{method} not supported")
        self.buf = b""

    def read(self, n: int) -> bytes:
        parts, have = [self.buf], len(self.buf)
        while have < n:
            want = n - have
            try:
                if self.method == "lzma":
                    if self.d.eof:
                        break
                    out = self.d.decompress(self.pending, max_length=want)
                    self.pending = b""
                    if not out and self.d.needs_input:
                        break
                else:
                    out = self.d.decompress(self.pending, want)
                    self.pending = self.d.unconsumed_tail
                    if not out:
                        break
            except (lzma.LZMAError, zlib.error) as e:
                raise NsisError(f"damaged {self.method} data: {e}") from None
            parts.append(out)
            have += len(out)
        data = b"".join(parts)
        self.buf = data[n:]
        return data[:n]


def _method(raw: bytes) -> str:
    if _lzma_filters(raw) is not None:
        return "lzma"
    if raw[:1] == b"1" and raw[1:2] < b"\x0e":
        return "bzip2"
    return "zlib"


def _inflate(raw: bytes, method: str, limit: int) -> bytes:
    out = Stream(raw, method).read(limit + 1)
    if len(out) > limit:
        raise NsisError("larger than allowed")
    return out


def blocks(data: bytes, inst: Installer, limit: int) -> tuple[bytes, Iterator[tuple[int, bytes | None, str]]]:
    """The script header and an iterator of (offset, bytes or None, note) for each data block.
    Offsets count from the end of the header block, as the script's instructions do."""
    body = data[inst.start + FIRST_HEADER.size:inst.end]
    first = struct.unpack_from("<I", body)[0] if len(body) >= 4 else 0
    # Solid streams are tried first: the first bytes of an LZMA stream also look like a length.
    for method in ("lzma", "zlib"):
        if method == "lzma" and _lzma_filters(body) is None:
            continue
        try:
            s = Stream(body, method)
            if struct.unpack("<I", s.read(4).ljust(4, b"\0"))[0] == inst.header_size:
                header = s.read(inst.header_size)
                if len(header) == inst.header_size:
                    return header, _solid_blocks(s, limit)
        except NsisError:
            pass
    if _method(body) == "bzip2" or (first & COMPRESSED and _method(body[4:]) == "bzip2"):
        raise NsisError("compressed with NSIS's bzip2 variant, which ZScan doesn't read")
    n = first & ~COMPRESSED
    if n > len(body) - 4:
        raise NsisError("unrecognised layout")
    raw = body[4:4 + n]
    header = _inflate(raw, _method(raw), MAX_HEADER) if first & COMPRESSED else raw
    if len(header) != inst.header_size:
        raise NsisError("script header has the wrong size")
    return header, _plain_blocks(body[4 + n:], limit)


def _solid_blocks(s: Stream, limit: int):
    pos = 0
    while True:
        head = s.read(4)
        if len(head) < 4:
            return
        n = struct.unpack("<I", head)[0]
        if n > limit:
            yield pos, None, f"larger than {limit // 2**20} MiB, skipped"
            return      # the rest of a solid stream can't be reached without reading this
        body = s.read(n)
        if len(body) < n:
            yield pos, None, "the installer data ends early"
            return
        yield pos, body, ""
        pos += 4 + n


def _plain_blocks(rest: bytes, limit: int):
    pos = 0
    while pos + 4 <= len(rest):
        word = struct.unpack_from("<I", rest, pos)[0]
        n = word & ~COMPRESSED
        raw = rest[pos + 4:pos + 4 + n]
        if len(raw) < n:
            if pos + 4 + 4 < len(rest):     # a trailing CRC is 4 bytes; anything else is damage
                yield pos, None, "the installer data ends early"
            return
        if word & COMPRESSED:
            try:
                yield pos, _inflate(raw, _method(raw), limit), ""
            except NsisError as e:
                yield pos, None, str(e)
        else:
            yield pos, raw, ""
        pos += 4 + n


# ---------------------------------------------------------------- the script

class Strings:
    def __init__(self, header: bytes):
        off = struct.unpack_from("<I", header, 4 + 8 * NB_STRINGS)[0]
        self.table = header[off:]
        # NSIS 3 Unicode installers store UTF-16: the table opens with the empty string (00 00)
        # and most high bytes are zero.
        sample = self.table[:512]
        self.wide = sample[:2] == b"\0\0" and sample[1::2].count(0) > len(sample) // 3
        # NSIS 3 marks variables and the like with bytes 1-4; NSIS 2 used 252-255, which NSIS 3
        # gave back to ordinary text.
        self.nsis3 = self.wide or any(b in self.table for b in (b"\x01", b"\x02", b"\x03", b"\x04"))

    def get(self, i: int) -> str:
        if i < 0:
            return ""
        if self.wide:
            return self._wide(i * 2)
        return self._narrow(i)

    def _narrow(self, at: int) -> str:
        out, t = [], self.table
        while at < len(t) and t[at]:
            c = t[at]
            kind = (NSIS3_CODES.get(c) if self.nsis3 else NSIS2_CODES.get(c))
            if kind is not None and at + 2 < len(t):
                code = (t[at + 1] & 0x7F) | ((t[at + 2] & 0x7F) << 7)
                out.append(_special(kind, code, t[at + 1], t[at + 2]))
                at += 3
                continue
            out.append(chr(c))
            at += 1
        return "".join(out)

    def _wide(self, at: int) -> str:
        out, t = [], self.table
        while at + 1 < len(t):
            c = t[at] | t[at + 1] << 8
            if not c:
                break
            if c in NSIS3_CODES and at + 3 < len(t):
                lo, hi = t[at + 2], t[at + 3]
                out.append(_special(NSIS3_CODES[c], (lo & 0x7F) | ((hi & 0x7F) << 7), lo, hi))
                at += 4
                continue
            out.append(chr(c))
            at += 2
        return "".join(out)


SKIP, VAR, SHELL, LANG = range(4)
NSIS3_CODES = {1: LANG, 2: SHELL, 3: VAR, 4: SKIP}
NSIS2_CODES = {252: SKIP, 253: VAR, 254: SHELL, 255: LANG}
# A few CSIDL shell folders by number, for readable names; the rest are shown by number.
SHELL_FOLDERS = {0x00: "DESKTOP", 0x02: "SMPROGRAMS", 0x05: "DOCUMENTS", 0x07: "SMSTARTUP",
                 0x0B: "STARTMENU", 0x1A: "APPDATA", 0x1C: "LOCALAPPDATA", 0x23: "COMMONAPPDATA",
                 0x24: "WINDIR", 0x25: "SYSDIR", 0x26: "PROGRAMFILES", 0x2B: "COMMONFILES"}


def _special(kind: int, code: int, lo: int, hi: int) -> str:
    if kind == VAR:
        if code < 10:
            return f"${code}"
        if code < 20:
            return f"$R{code - 10}"
        return "$" + (VARS[code - 20] if code - 20 < len(VARS) else f"VAR{code}")
    if kind == SHELL:       # e.g. $APPDATA, $SYSDIR: CSIDL numbers (the second for 64-bit/all users)
        folder = SHELL_FOLDERS.get(lo & 0x7F) or SHELL_FOLDERS.get(hi & 0x7F)
        return f"${folder}" if folder else f"$SHELL[{lo:02x}{hi:02x}]"
    if kind == LANG:
        return "$(LANG)"
    return ""


def file_names(header: bytes) -> dict:
    """Data block offset -> the path the script extracts it to (e.g. $INSTDIR\\sub\\a.dll)."""
    off, num = struct.unpack_from("<II", header, 4 + 8 * NB_ENTRIES)
    if off + num * ENTRY_SIZE > len(header):
        return {}
    strings = Strings(header)
    names, outdir = {}, ""
    for k in range(num):
        which, *p = struct.unpack_from("<7i", header, off + k * ENTRY_SIZE)
        if which == EW_CREATEDIR and p[1]:
            outdir = strings.get(p[0])
        elif which == EW_EXTRACTFILE:
            name = strings.get(p[1])
            if name:
                full = name if (":" in name or name.startswith(("$", "\\"))) else f"{outdir}\\{name}"
                names.setdefault(p[2], full.lstrip("\\"))
    return names


def members(data: bytes, inst: Installer, budget: Budget) -> Iterator[Member]:
    lim = budget.limits
    try:
        header, it = blocks(data, inst, lim.max_member_bytes)
    except (NsisError, struct.error) as e:
        yield Member("", note=f"NSIS installer not unpacked: {e}")
        return
    try:
        names = file_names(header)
    except struct.error:
        names = {}
    count = 0
    try:
        for pos, body, note in it:
            name = names.get(pos, f"[installer data at {pos}]")   # uninstaller, icons, ...
            count += 1
            if count > lim.max_members:
                yield Member("", note=f"only the first {lim.max_members} installer files scanned")
                return
            if body is None:
                yield Member(name, note=note)
                continue
            if not budget.take(len(body)):
                yield Member(name, note="archive size budget used up, skipped")
                return
            yield Member(name, data=body)
    except NsisError as e:
        yield Member("", note=f"NSIS installer partly unpacked: {e}")
