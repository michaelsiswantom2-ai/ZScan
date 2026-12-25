"""Objects embedded in Office documents and RTF: packaged files and Equation Editor data.

Office documents carry other files, and other programs' data, as OLE objects. ZScan takes them
out and checks them, without opening or running anything:

- Packaged files (an "OLE Package" object, the "\\x01Ole10Native" stream): any file dragged into
  a document. Its icon shows a label of the sender's choosing, and double-clicking it opens the
  file, so documents carrying a script, shortcut or program this way are a long-standing malware
  trick. The file is scanned like any other, and the document is flagged when it is one that
  runs code.
- Embedded documents (an Office 2007+ file in a "Package" stream, a PDF in "CONTENTS") are
  scanned like attachments.
- Equation Editor objects (Microsoft Equation 3.0). EQNEDT32.EXE copied parts of their MTEF data
  into fixed-size buffers: an overlong font name (CVE-2017-11882, CVE-2018-0802) or matrix record
  (CVE-2018-0798) runs the sender's code. Microsoft removed the program in 2018, but documents
  exploiting it are still among the most sent. The data is followed record by record (MTEF
  version 3) and those shapes are flagged.
- Linked objects, which point at a file or a web address instead of carrying their data
  (CVE-2017-0199 and its relatives): see olelinks.py.

Where objects live:
- .doc: storages under ObjectPool; .xls: root storages named MBD########; Office 2007+:
  "embeddings/oleObject*.bin" members, each an OLE file whose root is the object; OpenDocument:
  "Object N" members. Every storage of an OLE file is looked at.
- .ppt: ExOleObjStg records in the "PowerPoint Document" stream, each an OLE file of its own,
  zlib-compressed when the record's instance is 1.
- RTF: the hex of an \\objdata destination is an OLE 1.0 object (MS-OLEDS 2.2): a class name,
  then native data, which is an OLE file, a packaged file (class "Package") or Equation Editor
  data (class "Equation.3").
"""
from __future__ import annotations

import binascii
import re
import struct
import zlib
from dataclasses import dataclass
from typing import Iterator

from . import names as file_names, olelinks
from .analysis import Finding, detect_type
from .archives import Budget, Member

try:
    import olefile
except ImportError:      # optional at import time; the scanner says when it is missing
    olefile = None

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
EQUATION_CLSID = "0002CE02-0000-0000-C000-000000000046"     # Microsoft Equation 3.0
PACKAGE_CLSID = "0003000C-0000-0000-C000-000000000046"      # OLE Package (packager.dll)
MAX_OBJECTS = 256            # objects looked at in one file
MAX_NAME = 32768             # bytes in one name inside an object
EMBEDDED = "embedded-file"   # finding groups: a document's packaged files count once,
EQUATION = "equation-editor" # and so do its Equation Editor exploits
FONT_LIMIT = 31              # LF_FACESIZE: a Windows font name and its NUL fit in 32 bytes
MATRIX_LIMIT = 31            # the most rows or columns Equation Editor lets a matrix have
EXOLEOBJSTG = 0x1011         # PowerPoint record holding an embedded object's OLE file

_RISK_TITLES = {4: "Document carries a file that runs code", 3: "Document carries a risky file",
                2: "Document carries a web page"}


# ---------------------------------------------------------------- packaged files

@dataclass
class Packaged:
    """A file in an OLE Package object: the label under its icon, the path it was packaged from,
    and the temporary path Windows saves it to when it is opened."""
    label: str
    source: str
    temp: str
    data: bytes

    @property
    def names(self) -> list[str]:
        """Its distinct file names: the label first, then the saved and original ones."""
        out: list[str] = []
        for path in (self.label, self.temp, self.source):
            base = _base(path)
            if base and base not in out:
                out.append(base)
        return out


def _base(path: str) -> str:
    """The last part of a path, without control characters."""
    return "".join(c for c in re.split(r"[\\/]", path)[-1] if c >= " " and c != "\x7f").strip()


def _zstring(raw: bytes, at: int) -> tuple[str, int]:
    end = raw.index(b"\0", at, at + MAX_NAME)       # ValueError when there is none
    return raw[at:end].decode("cp1252", "replace"), end + 1


def packaged(raw: bytes, sized: bool = True) -> Packaged | None:
    """The file in an OLE Package object's native data: an "\\x01Ole10Native" stream, whose first
    4 bytes give the size of the rest (sized), or the native data of an RTF object of class Package.

    The layout (packager.dll's, not in MS-OLEDS): a word that is 2, the label and the original path
    (NUL-terminated), 4 bytes (0x00030000 for an embedded file), the temporary path (its length
    first), the file (its size first), then optionally Unicode copies of the temporary path, label
    and original path, each with its length in characters first."""
    try:
        at = 0
        if sized:
            total, = struct.unpack_from("<I", raw, 0)
            if total <= len(raw) - 4:
                raw = raw[:4 + total]
            at = 4
        label, at = _zstring(raw, at + 2)
        source, at = _zstring(raw, at)
        _kind, n = struct.unpack_from("<II", raw, at)
        if n > MAX_NAME or at + 8 + n > len(raw):
            return None
        temp = raw[at + 8:at + 8 + n].split(b"\0", 1)[0].decode("cp1252", "replace")
        at += 8 + n
        size, = struct.unpack_from("<I", raw, at)
        at += 4
        if at + size > len(raw):
            return None
        data = raw[at:at + size]
    except (ValueError, struct.error):
        return None
    at += size
    wide = []
    while len(wide) < 3 and at + 4 <= len(raw):
        chars, = struct.unpack_from("<I", raw, at)
        if chars > MAX_NAME // 2 or at + 4 + 2 * chars > len(raw):
            break
        wide.append(raw[at + 4:at + 4 + 2 * chars].decode("utf-16-le", "replace").split("\0", 1)[0])
        at += 4 + 2 * chars
    if len(wide) == 3 and all(wide):
        temp, label, source = wide
    return Packaged(label, source, temp, data)


# ---------------------------------------------------------------- Equation Editor (MTEF)

@dataclass
class Equation:
    """What following one Equation Editor object's MTEF data found."""
    version: int = 0
    font: int = 0          # the longest font name, in bytes
    matrix: int = 0        # the most rows or columns a matrix record gives
    trouble: str = ""      # why the data could not be followed to its end ("" when it could)
    reached: int = 0       # how far the walk got
    checked: bool = True   # False: a format version this check doesn't follow


def equation_data(raw: bytes, header: bool | None = None) -> bytes:
    """The MTEF data of an Equation Editor object. An "Equation Native" stream starts with a 28-byte
    EQNOLEFILEHDR (header=True), whose cbObject gives the MTEF length; native data from an OLE 1.0
    object or "\\x01Ole10Native" stream may or may not have one (header=None: decide by its
    first bytes)."""
    if header is None:
        header = len(raw) >= 28 and raw[:2] == b"\x1c\x00"
    if not header:
        return raw
    if len(raw) < 28:
        return b""
    n, = struct.unpack_from("<I", raw, 8)
    body = raw[28:]
    return body[:n] if 0 < n <= len(body) else body


def _parts(n: int) -> int:
    """Bytes of a matrix record's row or column partition lines: 2 bits for each of n + 1 lines."""
    return ((n + 1) * 2 + 7) // 8


def _ruler(m: bytes, pos: int) -> int:
    """Skip the RULER record at pos: its tag, the number of tab stops, then 3 bytes for each."""
    if m[pos] & 0x0F != 7:
        raise ValueError("not a ruler record")
    return pos + 2 + 3 * m[pos + 1]


MAX_RECORDS = 100_000


def _walk(m: bytes, embell: int) -> Equation:
    """Follow MTEF version 3 records (the Equation Editor's format) from the 5-byte header to the
    END that closes the top level. embell: bytes in an EMBELL record (2 by the specification;
    LibreOffice writes 3)."""
    out = Equation(version=m[0] if m else 0)
    pos, depth, count, n = 5, 0, 0, len(m)
    try:
        while True:
            out.reached = pos
            if pos >= n:
                out.trouble = "the data ends inside a list of records"
                return out
            count += 1
            if count > MAX_RECORDS:
                out.trouble = "too many records"
                return out
            tag = m[pos]
            kind, flags = tag & 0x0F, tag >> 4
            pos += 1
            if kind == 0:                       # END closes a list
                if depth == 0:
                    if m[pos:].strip(b"\0"):
                        out.trouble = "more data after the end"
                    return out
                depth -= 1
                continue
            if kind <= 6 and flags & 0x8:       # a nudge: 2 bytes, or 6 when both are 128
                pos += 6 if m[pos] == 0x80 and m[pos + 1] == 0x80 else 2
            if kind == 1:                       # LINE: line spacing, a ruler, then its records
                if flags & 0x4:
                    pos += 2
                if flags & 0x2:
                    pos = _ruler(m, pos)
                if not flags & 0x1:             # an empty line has no list
                    depth += 1
            elif kind == 2:                     # CHAR: typeface, 16-bit character
                pos += 3
                if flags & 0x2:                 # then a list of embellishments
                    depth += 1
            elif kind == 3:                     # TMPL: selector, variation, options, then its slots
                pos += 3
                depth += 1
            elif kind == 4:                     # PILE: alignments, a ruler, then its lines
                pos += 2
                if flags & 0x2:
                    pos = _ruler(m, pos)
                depth += 1
            elif kind == 5:                     # MATRIX: alignments, rows, columns, partition lines, cells
                rows, cols = m[pos + 3], m[pos + 4]
                out.matrix = max(out.matrix, rows, cols)
                pos += 5 + _parts(rows) + _parts(cols)
                depth += 1
            elif kind == 6:                     # EMBELL
                pos += embell - 1
            elif kind == 7:                     # RULER
                pos = _ruler(m, pos - 1)
            elif kind == 8:                     # FONT: typeface, style, name
                end = m.index(b"\0", pos + 2)
                out.font = max(out.font, end - pos - 2)
                pos = end + 1
            elif kind == 9:                     # SIZE
                pos += {101: 3, 100: 4}.get(m[pos], 2)
            elif kind == 15:
                out.trouble = "a record of an unknown kind"
                return out
            # 10 to 14 (FULL, SUB, SUB2, SYM, SUBSYM) are a tag alone.
            if pos > n:
                out.trouble = "a record runs past the end of the data"
                return out
    except (IndexError, ValueError):
        out.trouble = "a record runs past the end of the data"
        return out


def check_mtef(m: bytes) -> Equation:
    """Follow MTEF data. Version 3 is what Equation Editor 3.0 reads and writes; it is walked both
    ways an EMBELL record is written, and is well formed when either way reaches its end. Fonts
    and matrices are read from that walk, or from the one that got further."""
    if not m or m[0] != 3:
        return Equation(version=m[0] if m else 0, checked=False)
    walks = [_walk(m, 2), _walk(m, 3)]
    clean = [w for w in walks if not w.trouble]
    return clean[0] if clean else max(walks, key=lambda w: w.reached)


# ---------------------------------------------------------------- RTF objects

_OBJDATA = re.compile(rb"\\objdata(?![A-Za-z])(?:-?\d{1,10})? ?")
_TOKEN = re.compile(rb"\\bin(-?\d{1,10}) ?|\\[A-Za-z]{1,32}(?:-?\d{1,10})? ?|\\'..|\\.|[{}]|[0-9A-Fa-f]+", re.S)
MAX_TOKENS = 4_000_000


def objdata(rtf: bytes, start: int, limit: int) -> tuple[bytes, bool]:
    """The bytes an RTF \\objdata destination gives, from start (just after the control word) to the
    end of its group: its hex digits, leaving out control words, nested groups and anything else,
    as Word does; \\binN gives N raw bytes. Returns (data, complete): at most limit bytes are read."""
    out: list[bytes] = []
    have, depth, tokens, pos = 0, 0, 0, start
    while True:
        restart = False
        for m in _TOKEN.finditer(rtf, pos):
            tokens += 1
            if tokens > MAX_TOKENS:
                return _unhex(out), False
            if m.group(1) is not None:          # \binN: N raw bytes follow
                n = max(0, int(m.group(1)))
                if depth == 0:
                    out.append(binascii.hexlify(rtf[m.end():m.end() + n]))
                    have += 2 * n
                pos, restart = m.end() + n, True
                break
            c = m.group()[0]
            if c == 0x7B:                       # {
                depth += 1
            elif c == 0x7D:                     # }
                if depth == 0:
                    return _unhex(out), True
                depth -= 1
            elif c != 0x5C and depth == 0:      # hex digits (a backslash starts a control word)
                out.append(m.group())
                have += len(out[-1])
            if have > 2 * limit:
                return _unhex(out)[:limit], False
        if not restart:
            return _unhex(out), True            # the file ends inside the group


def _unhex(chunks: list) -> bytes:
    digits = b"".join(chunks)
    return binascii.unhexlify(digits[:len(digits) // 2 * 2])


def ole1(raw: bytes) -> tuple[str, bytes, int] | None:
    """(class name, native data, the size it claims) of an embedded OLE 1.0 object (MS-OLEDS 2.2.4
    ObjectHeader, 2.2.5 EmbeddedObject), or None for a linked or unreadable one."""
    try:
        _version, fmt = struct.unpack_from("<II", raw, 0)
        if fmt != 2:
            return None
        pos, names = 8, []
        for _ in range(3):                      # class, topic and item names
            n, = struct.unpack_from("<I", raw, pos)
            if n > MAX_NAME:
                return None
            names.append(raw[pos + 4:pos + 4 + n].split(b"\0", 1)[0].decode("cp1252", "replace"))
            pos += 4 + n
        size, = struct.unpack_from("<I", raw, pos)
    except struct.error:
        return None
    return names[0].strip(), raw[pos + 4:pos + 4 + size], size


# ---------------------------------------------------------------- PowerPoint objects

def ppt_objects(stream: bytes, limit: int) -> Iterator[tuple[int, bytes | None]]:
    """(offset, OLE file) for each ExOleObjStg record among the top-level records of a
    "PowerPoint Document" stream; None when it could not be decompressed within limit bytes."""
    pos = 0
    while pos + 8 <= len(stream):
        verinst, rtype, rlen = struct.unpack_from("<HHI", stream, pos)
        body = stream[pos + 8:pos + 8 + rlen]
        if rtype == EXOLEOBJSTG:
            if verinst >> 4 == 1:               # compressed: the size it unpacks to, then zlib data
                try:
                    unz = zlib.decompressobj()
                    body = unz.decompress(body[4:], limit + 1)
                except zlib.error:
                    body = b""
                if len(body) > limit:
                    body = b""
            yield pos, body if body[:8] == OLE_MAGIC else None
        if rlen > len(stream) - pos - 8:
            return
        pos += 8 + rlen


# ---------------------------------------------------------------- one document's objects

_OBJECT_STREAMS = {"\x01ole10native", "equation native", "package", "contents"}


class Objects:
    """The objects embedded in an OLE file (a .doc, .xls or .ppt, an Office 2007+ oleObject*.bin,
    an OpenDocument "Object 1") or an RTF document. members() yields the files they carry and
    collects findings and notes on the way."""

    def __init__(self, data: bytes, kind: str):
        self.data = data
        self.kind = kind                        # "ole" or "rtf"
        self.found: list[Finding] = []
        self.notes: list[str] = []
        self.equations: list[tuple[str, Equation]] = []
        self.links: list[tuple[str, list]] = []          # (where, the monikers of each source)
        self.count = 0
        self._limit = 64 << 20

    def members(self, budget: Budget) -> Iterator[Member]:
        """Packaged files, embedded documents and OLE files inside the document. A packaged file
        that runs code gets the document a finding."""
        self._limit = budget.limits.max_member_bytes
        names: list[str] = []
        for name, blob, package in (self._rtf() if self.kind == "rtf" else self._ole()):
            if package is not None:
                self._rate(package, blob)
                names += package.names[:2]
            if len(blob) > self._limit or not budget.take(len(blob)):
                yield Member(name, note="embedded object too large or size budget used up, not scanned")
            else:
                yield Member(name, blob)
        for severity, title, detail in file_names.tricks(names):
            self.found.append(Finding("document", title, severity, detail))
        self._equation_findings()
        self._link_findings()

    def _more(self) -> bool:
        """Count one more object; False once there are too many to look at."""
        self.count += 1
        if self.count == MAX_OBJECTS + 1:
            self.notes.append(f"more than {MAX_OBJECTS} embedded objects: the rest were not checked")
        return self.count <= MAX_OBJECTS

    # OLE files

    def _ole(self) -> Iterator[tuple[str, bytes, Packaged | None]]:
        if olefile is None:
            return
        try:
            ole = olefile.OleFileIO(self.data)
            streams = ole.listdir(streams=True, storages=False)
        except Exception:  # noqa: BLE001 - damaged OLE files are reported by the document checks
            return
        for path in streams:
            low = path[-1].lower()
            if low == "powerpoint document":
                yield from self._ppt(ole, path)
                continue
            if low == "\x01ole":
                self._link_stream(ole, path)
                continue
            if low not in _OBJECT_STREAMS or not self._more():
                continue
            parent, where = path[:-1], "/".join(path)
            try:
                clsid = (ole.getclsid(parent) if parent else ole.root.clsid).upper()
            except Exception:  # noqa: BLE001
                clsid = ""
            if low in ("package", "contents"):
                # Other programs keep their own data in streams with these names: only an Office
                # 2007+ document or a PDF is taken out.
                head = self._read(ole, path, 1024)
                if head is None or not (head[:4] == b"PK\x03\x04" if low == "package"
                                        else head.lstrip()[:5] == b"%PDF-"):
                    continue
            raw = self._read(ole, path)
            if raw is None:
                continue
            if low == "equation native":
                self._equation(where, equation_data(raw, header=True), clsid == EQUATION_CLSID)
            elif low == "\x01ole10native" and clsid == EQUATION_CLSID:
                size, = struct.unpack_from("<I", raw.ljust(4, b"\0"), 0)
                self._equation(where, equation_data(raw[4:4 + size]), True)
            elif low == "\x01ole10native":
                # An OLE 1.0 object's data (a Paint picture, say) is kept the same way: unless the
                # object says it is a package, the packager's marker word must be there too.
                found = packaged(raw) if clsid in (PACKAGE_CLSID, "") or raw[4:6] == b"\x02\x00" else None
                if found is not None:
                    name = found.names[0] if found.names else "packaged file"
                    yield "/".join(parent + [name]), found.data, found
            else:
                yield where, raw, None

    def _read(self, ole, path: list, peek: int = 0) -> bytes | None:
        """A stream's bytes (only the first peek of them, when given), or None when it is too large
        to take out or can't be read."""
        try:
            if ole.get_size(path) > self._limit:
                if not peek:
                    self.notes.append(f"{'/'.join(path)}: embedded object too large, not checked")
                return None
            stream = ole.openstream(path)
            return stream.read(peek) if peek else stream.read()
        except Exception:  # noqa: BLE001 - one broken stream must not stop the others
            return None

    def _ppt(self, ole, path: list) -> Iterator[tuple[str, bytes, Packaged | None]]:
        stream = self._read(ole, path)
        if stream is None:
            return
        for offset, blob in ppt_objects(stream, self._limit):
            if not self._more():
                return
            if blob is None:
                self.notes.append(f"PowerPoint object at {offset}: too large or damaged, not scanned")
            else:
                self._peek_links(blob, f"Object {self.count}")
                yield f"Object {self.count}", blob, None

    def _link_stream(self, ole, path: list, prefix: str = "") -> None:
        """A linked object's sources, from its \\x01Ole stream (an embedded object's has 20 bytes)."""
        try:
            if ole.get_size(path) <= 20 or len(self.links) >= MAX_OBJECTS:
                return
        except Exception:  # noqa: BLE001
            return
        raw = self._read(ole, path)
        chains = olelinks.ole_links(raw) if raw is not None else []
        if chains:
            self.links.append(("/".join(([prefix] if prefix else []) + path[:-1]), chains))

    def _peek_links(self, cfb: bytes, prefix: str) -> None:
        """Links in an OLE file the document carries (a PowerPoint or RTF object): reported on the
        document, which fetches them when it opens, as well as on the object."""
        try:
            ole = olefile.OleFileIO(cfb)
            streams = ole.listdir(streams=True, storages=False)
        except Exception:  # noqa: BLE001 - a damaged one: look for monikers by their class IDs
            chains = olelinks.carve(cfb)
            if chains:
                self.links.append((prefix, chains))
            return
        for path in streams:
            if path[-1].lower() == "\x01ole":
                self._link_stream(ole, path, prefix)

    # RTF

    def _rtf(self) -> Iterator[tuple[str, bytes, Packaged | None]]:
        for m in _OBJDATA.finditer(self.data):
            if not self._more():
                return
            raw, complete = objdata(self.data, m.end(), self._limit)
            name = f"Object {self.count}"
            if not complete:
                self.notes.append(f"{name}: object data too large or too broken up, not fully read")
            obj = ole1(raw)
            if obj is None:
                linked = olelinks.ole1_link(raw)            # an OLE 1.0 link: the topic is its source
                if linked and linked[1]:
                    self.links.append((f"{name} ({linked[0]})" if linked[0] else name,
                                       [[olelinks.Link("file", linked[1])]]))
                continue
            cls, native, _size = obj
            if native[:8] == OLE_MAGIC:
                self._peek_links(native, name)
                yield name, native, None
                continue
            if cls.lower() == "ole2link":                   # a linked object, its OLE file damaged
                chains = olelinks.carve(native)
                if chains:
                    self.links.append((name, chains))
            if cls.lower() == "package":
                found = packaged(native, sized=False)
                if found is not None:
                    yield f"{name}/{found.names[0] if found.names else 'packaged file'}", found.data, found
            elif cls.lower() == "equation.3":
                self._equation(f"{name} ({cls})", equation_data(native), True)
            elif native:
                yield name, native, None

    # findings

    def _rate(self, package: Packaged, blob: bytes) -> None:
        """A finding for a packaged file that runs code, or is another kind mail filters stop."""
        from . import mail          # mail.py reads files dragged into messages with packaged()
        kind = detect_type(blob)
        sev, what, name = 0, "", ""
        for candidate in package.names:
            s, w = mail.classify(candidate, kind)
            if w == "is a program or installer":
                s = 4               # documents have no reason to carry one
            if s > sev:
                sev, what, name = s, w, candidate
        if not sev:
            return
        shown = package.names[0]
        detail = f"{shown}, which {what}" if name == shown else f"{shown} (saved as {name}), which {what}"
        self.found.append(Finding("document", _RISK_TITLES[min(sev, 4)], min(sev, 4),
                                  detail + "; double-clicking its icon opens it", group=EMBEDDED))

    def _equation(self, where: str, mtef: bytes, eq3: bool) -> None:
        """Check one object's MTEF data. eq3: the object is an Equation Editor 3.0 one by its class;
        otherwise data in another format version is MathType's own and left alone."""
        if mtef:
            result = check_mtef(mtef)
            if result.checked or eq3 or result.version < 3:
                self.equations.append((where, result))

    def _equation_findings(self) -> None:
        if not self.equations:
            return
        fonts = [(w, e) for w, e in self.equations if e.font > FONT_LIMIT]
        matrices = [(w, e) for w, e in self.equations if e.matrix > MATRIX_LIMIT]
        if fonts:
            w, e = fonts[0]
            self.found.append(Finding(
                "document", "Equation Editor exploit (CVE-2017-11882, CVE-2018-0802)", 5,
                f"{w}: a font name of {e.font} bytes, where Windows allows {FONT_LIMIT}: it overflows "
                "the Equation Editor's buffer", group=EQUATION))
        if matrices:
            w, e = matrices[0]
            if e.trouble:
                self.found.append(Finding(
                    "document", "Equation Editor exploit (CVE-2018-0798)", 5,
                    f"{w}: a matrix of {e.matrix} rows or columns (at most {MATRIX_LIMIT}), and the data "
                    f"stops being an equation ({e.trouble})", group=EQUATION))
            else:
                self.found.append(Finding(
                    "document", "Equation Editor object with an oversized matrix", 4,
                    f"{w}: {e.matrix} rows or columns, more than the Equation Editor allows "
                    f"({MATRIX_LIMIT}); the overflow behind CVE-2018-0798", group=EQUATION))
        if fonts or matrices:
            return
        n = len(self.equations)
        broken = sum(1 for _, e in self.equations if e.checked and e.trouble)
        old = sum(1 for _, e in self.equations if not e.checked)
        detail = f"{n} object{'s' if n > 1 else ''}, no exploit shapes found"
        if broken:
            detail += f"; the data of {broken} could not be followed to its end"
        if old:
            detail += f"; {old} in another format version, not checked"
        self.found.append(Finding("document", "Equation Editor object", 1, detail))

    def _link_findings(self) -> None:
        for where, chains in self.links:
            for severity, title, detail in olelinks.rate(where, chains):
                self.found.append(Finding("document", title, severity, detail, group=olelinks.LINKED))
