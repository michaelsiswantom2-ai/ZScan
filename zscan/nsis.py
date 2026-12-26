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

from .archives import Budget, Member, Stream, Work, too_much_work

SIG = b"\xef\xbe\xad\xdeNullsoftInst"
FIRST_HEADER = struct.Struct("<I16sII")     # flags, signature, header size, size of all of it
COMPRESSED = 0x80000000
EW_CREATEDIR, EW_EXTRACTFILE = 11, 20       # SetOutPath is CreateDir with its second param set
ENTRY_SIZE = 28                             # which + 6 params
NB_ENTRIES, NB_STRINGS = 2, 3
MAX_HEADER = 64 << 20
MAX_FILES = 200_000                         # of which the names are looked up
MAX_NAME = 8192                             # characters read of one (NSIS itself: 1,024, or this in some builds)
MAX_NAMES = 4 << 20                         # characters read of all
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


class _Stream(Stream):
    def __init__(self, raw: bytes, method: str, work: Work):
        self.method = method
        if method == "lzma":
            setup = _lzma_filters(raw)
            if setup is None:
                raise NsisError("not an LZMA stream")
            filters, at = setup
            super().__init__(lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters), raw, work, at)
        elif method == "zlib":
            super().__init__(zlib.decompressobj(-15), raw, work)
        else:
            raise NsisError(f"{method} not supported")

    def read(self, n: int) -> bytes:
        try:
            data = super().read(n)
        except (lzma.LZMAError, zlib.error) as e:
            raise NsisError(f"damaged {self.method} data: {e}") from None
        if self.work.over:
            raise NsisError("not unpacked")
        return data


def _method(raw: bytes) -> str:
    if _lzma_filters(raw) is not None:
        return "lzma"
    if raw[:1] == b"1" and raw[1:2] < b"\x0e":
        return "bzip2"
    return "zlib"


def _inflate(raw: bytes, method: str, limit: int, work: Work) -> bytes:
    out = _Stream(raw, method, work).read(limit + 1)
    if len(out) > limit:
        raise NsisError("larger than allowed")
    return out


def blocks(data: bytes, inst: Installer, limit: int, work: Work
           ) -> tuple[bytes, Iterator[tuple[int, bytes | None, str]]]:
    """The script header and an iterator of (offset, bytes or None, note) for each data block.
    Offsets count from the end of the header block, as the script's instructions do."""
    body = data[inst.start + FIRST_HEADER.size:inst.end]
    first = struct.unpack_from("<I", body)[0] if len(body) >= 4 else 0
    # Solid streams are tried first: the first bytes of an LZMA stream also look like a length.
    for method in ("lzma", "zlib"):
        if method == "lzma" and _lzma_filters(body) is None:
            continue
        try:
            s = _Stream(body, method, work)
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
    header = _inflate(raw, _method(raw), MAX_HEADER, work) if first & COMPRESSED else raw
    if len(header) != inst.header_size:
        raise NsisError("script header has the wrong size")
    return header, _plain_blocks(body[4 + n:], limit, work)


def _solid_blocks(s: _Stream, limit: int):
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


def _plain_blocks(rest: bytes, limit: int, work: Work):
    pos = 0
    while pos + 4 <= len(rest) and not work.over:
        word = struct.unpack_from("<I", rest, pos)[0]
        n = word & ~COMPRESSED
        raw = rest[pos + 4:pos + 4 + n]
        if len(raw) < n:
            if pos + 4 + 4 < len(rest):     # a trailing CRC is 4 bytes; anything else is damage
                yield pos, None, "the installer data ends early"
            return
        if word & COMPRESSED:
            try:
                yield pos, _inflate(raw, _method(raw), limit, work), ""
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
        self.codes = NSIS3_CODES if self.wide or any(bytes([b]) in self.table for b in NSIS3_CODES) else NSIS2_CODES
        self.step = 2 if self.wide else 1       # bytes of a character
        self.known: dict[int, str] = {}
        self.left = MAX_NAMES

    def there(self, i: int) -> bool:
        """Whether there is such a string, and it isn't empty."""
        return i >= 0 and any(self.table[i * self.step:(i + 1) * self.step])

    def get(self, i: int) -> str:
        if i not in self.known:
            self.known[i] = self._read(i * self.step) if i >= 0 else ""
        return self.known[i]

    def _read(self, at: int) -> str:
        """The string there, up to its end or as much of it as may still be read."""
        out, t, begin = [], self.table, at
        stop = min(len(t), at + self.step * min(MAX_NAME, self.left))
        while at + self.step <= stop:
            c = t[at] | t[at + 1] << 8 if self.wide else t[at]
            if not c:
                break
            at += self.step
            kind = self.codes.get(c)
            if kind is None or at + 1 >= len(t):
                out.append(chr(c))
                continue
            lo, hi = t[at], t[at + 1]
            out.append(_special(kind, (lo & 0x7F) | ((hi & 0x7F) << 7), lo, hi))
            at += 2
        self.left -= max(at - begin, 0)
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


class FileNames:
    """The path the script extracts each data block to (e.g. $INSTDIR\\sub\\a.dll), by the block's offset. They are put
    together when asked for: a script can have a million instructions that all name the same long string."""

    def __init__(self, header: bytes):
        self.places: dict[int, tuple[int, int]] = {}        # offset -> numbers of the name and of the folder
        off, num = struct.unpack_from("<II", header, 4 + 8 * NB_ENTRIES)
        if off + num * ENTRY_SIZE > len(header):
            return
        self.strings, folder = Strings(header), -1
        for which, first, second, place, *_ in struct.iter_unpack("<7i", header[off:off + num * ENTRY_SIZE]):
            if which == EW_CREATEDIR and second:
                folder = first
            elif which == EW_EXTRACTFILE and place not in self.places and self.strings.there(second):
                self.places[place] = second, folder
                if len(self.places) == MAX_FILES:
                    break

    def get(self, offset: int) -> str:
        """The path, or "" for a block that no instruction names, such as the uninstaller or an icon."""
        if offset not in self.places:
            return ""
        name, folder = (self.strings.get(i) for i in self.places[offset])
        full = name if ":" in name or name.startswith(("$", "\\")) else f"{folder}\\{name}"
        return full.lstrip("\\")


def members(data: bytes, inst: Installer, budget: Budget) -> Iterator[Member]:
    lim, work = budget.limits, Work(budget.limits.max_work_bytes)
    try:
        header, it = blocks(data, inst, lim.max_member_bytes, work)
    except (NsisError, struct.error) as e:
        yield Member("", note=f"NSIS installer not unpacked: {e}")
        return
    try:
        names = FileNames(header)
    except struct.error:
        names = None
    count = 0
    try:
        for pos, body, note in it:
            name = names and names.get(pos) or f"[installer data at {pos}]"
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
    if work.over:
        yield Member("", note=too_much_work(lim))
