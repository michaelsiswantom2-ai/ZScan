"""Look inside PDF files: the scripts they run, the programs they start and the files they carry.

A malicious PDF works through what a PDF reader does when the document asks it to: run the
document's JavaScript (an exploit that fills memory with shellcode, or a script that saves an
attached program and opens it), start a program through a /Launch action, or open a web page.
zscan reads the objects itself, without a PDF library and without trusting the cross-reference
table, which damaged and hostile files get wrong (often on purpose): it finds every `N 0 obj`
(and the objects the table points at, even inside another object's data), undoes the stream
compression, including the object streams that hold most of a modern PDF's objects, and looks at
every action in the file, wherever it sits. The scripts, the attached files
and anything hidden in or after the document become members (`report.pdf!javascript.js`,
`report.pdf!invoice.exe`) that get the checks a file on disk would get. Nothing is rendered or run.

Encrypted PDFs are decrypted first when they open without a password, as most do (the encryption
only stops printing or copying, or hides the scripts from scanners): see pdfcrypt.py. Of one that
needs a password, the structure is checked but not the scripts and attached files. Exploits hidden
in fonts and images are not looked for.
"""
from __future__ import annotations

import base64
import bisect
import html
import re
import zlib
from collections import namedtuple
from typing import Iterator

from . import ciphers, mail, pdfcrypt
from .analysis import HIDDEN_ARCHIVES, PROGRAM_EXT, PROGRAM_WORDS, Finding, detect_type
from .archives import UNLOCKED, Budget, Member

TYPE = "pdf"
SOURCE = "pdf"
ATTACHMENT = "pdf-attachment"   # finding group: the risky files a PDF carries count once
MAX_OBJECTS = 500_000
MAX_NESTING = 100               # arrays and dictionaries inside one another in one object
MAX_NODES = 5_000_000           # arrays and dictionaries looked at in all
MAX_WORK = 256 << 20            # bytes unpacked for the reader's own use (object streams, scripts)
MAX_SCRIPT = 8 << 20            # bytes of one script, or of one XFA form
MAX_FILTERS = 8                 # a stream encoded more times than this is not a real one
SNIFF = 4096                    # bytes of each stream unpacked to see whether a program hides in it
MIN_TAIL = 64                   # bytes after the last %%EOF worth scanning
SHELLCODE_ESCAPES = 64          # %uXXXX escapes in the scripts: 128 bytes of machine code
MAX_DECRYPT = 256 << 20         # bytes of encrypted streams decrypted for one file
MAX_DECRYPT_PLAIN = 16 << 20    # ... in plain Python, without the cryptography package (8 MiB a second)

Ref = namedtuple("Ref", "num gen")


class Name(str):
    """A PDF name (/Type), decoded: "Type". Plain strings compare and hash the same."""
    __slots__ = ()


class Stream:
    """A stream object: its dictionary and where its (still encoded) data lies in the file."""
    __slots__ = ("info", "start", "end", "num", "gen")

    def __init__(self, info: dict, start: int, end: int, num: int = -1, gen: int = 0):
        self.info, self.start, self.end, self.num, self.gen = info, start, end, num, gen


class _Sealed:
    """A string in the body of an encrypted document, as stored: encrypted with the key of the
    object it is in (num gen). Not bytes, so that nothing takes it for the text it hides."""
    __slots__ = ("raw", "num", "gen")

    def __init__(self, raw: bytes, num: int, gen: int):
        self.raw, self.num, self.gen = raw, num, gen


class _Malformed(Exception):
    pass


class _Spans:
    """Byte ranges [start, end), for asking whether a position falls inside one of them."""

    def __init__(self, spans):
        self.spans = sorted(spans)
        self.starts = [a for a, _ in self.spans]
        self.reach, furthest = [], -1           # the furthest end among the ranges so far
        for _, b in self.spans:
            furthest = max(furthest, b)
            self.reach.append(furthest)

    def covers(self, at: int) -> bool:
        i = bisect.bisect_right(self.starts, at) - 1
        return i >= 0 and self.reach[i] > at


class _Packed:
    """An object in an object stream, not read yet."""
    __slots__ = ("parser", "pos", "end")

    def __init__(self, parser, pos: int, end: int):
        self.parser, self.pos, self.end = parser, pos, end


# ---------------------------------------------------------------- reading objects

_GAP = re.compile(rb"(?:[\x00\t\n\x0c\r ]+|%[^\r\n]*)*")      # white space and comments
_SPACE = re.compile(rb"[\x00\t\n\x0c\r ]*")
# One token after any white space. Comments are rare inside objects: when one (or a stray byte)
# stops the match, _GAP skips white space and comments and the match is tried again.
_TOKEN = re.compile(
    rb"[\x00\t\n\x0c\r ]*(?:"
    rb"(<<|\[)"                                   # 1: a dictionary or array opens
    rb"|(>>|\])"                                  # 2: ... and closes
    rb"|/([^\x00\t\n\x0c\r ()<>\[\]{}/%]*)"       # 3: a name
    rb"|(\()"                                     # 4: a literal string
    rb"|<([^<>]*)>"                               # 5: a hex string
    rb"|([+-]?(?:\d+\.?\d*|\.\d+))"               # 6: a number
    rb"|([A-Za-z]+))")                            # 7: a keyword
_STRING_SPECIAL = re.compile(rb"[()\\]")
_OCTAL = re.compile(rb"[0-7]{1,3}")
_ESCAPES = {ord("n"): b"\n", ord("r"): b"\r", ord("t"): b"\t", ord("b"): b"\b", ord("f"): b"\f"}
_NAME_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_NOT_HEX = re.compile(rb"[^0-9A-Fa-f]")
_KEYWORDS = {b"true": True, b"false": False, b"null": None}
_STOPS = {b"obj", b"endobj", b"stream", b"endstream", b"xref", b"trailer", b"startxref"}
_NOTHING = object()
_NAMES: dict[bytes, Name] = {}
# Names that malicious PDFs write with #xx escapes (/J#61vaScript) so that text searches miss them.
WATCHED = {"JS", "JavaScript", "OpenAction", "AA", "Launch", "EmbeddedFile", "EmbeddedFiles", "Filespec", "EF",
           "RichMedia", "XFA", "AcroForm", "URI", "SubmitForm", "ImportData", "GoToE", "GoToR", "Names", "S",
           "Type", "Action", "Filter", "FlateDecode", "ASCIIHexDecode", "ASCII85Decode", "LZWDecode",
           "RunLengthDecode", "ObjStm", "Encrypt", "JBIG2Decode", "Catalog", "Next", "Win"}


class _Parser:
    """Reads PDF values forgivingly: stray tokens are skipped, and a dictionary or array that is
    never closed ends where the object does."""

    def __init__(self, data: bytes, disguised: dict):
        self.data = data
        self.disguised = disguised      # an escaped name as written -> the keyword it spells
        self.stop = b""                 # the keyword that ended the last value early, if any
        self.owner: tuple[int, int] | None = None     # strings read are sealed with this object's key

    def parse(self, pos: int, limit: int = -1):
        """(value, position after it), reading no further than limit (the end of the data if
        negative). Raises _Malformed for absurd nesting."""
        data = self.data
        size = len(data) if limit < 0 else min(limit, len(data))
        match, names, owner = _TOKEN.match, _NAMES, self.owner
        stack: list = []                # open containers: (is_dict, items)
        self.stop = b""
        while True:
            m = match(data, pos, size)
            if m is None:
                pos = _GAP.match(data, pos, size).end()
                m = match(data, pos, size)
                if m is None:
                    if pos >= size:
                        return self._close(stack), pos
                    pos += 1            # a stray byte
                    continue
            kind, end = m.lastindex, m.end()
            if kind == 1:
                if len(stack) >= MAX_NESTING:
                    raise _Malformed("nested too deep")
                stack.append((m.group(1) == b"<<", []))
                pos = end
                continue
            if kind == 2:
                pos = end
                if not stack:
                    continue            # a stray close
                is_dict, items = stack.pop()
                value = _dictionary(items) if is_dict else items
            elif kind == 3:
                raw = m.group(3)
                value, pos = names.get(raw) or self._name(raw), end
            elif kind == 4:
                value, pos = _literal(data, end, size)
                if owner is not None:
                    value = _Sealed(value, *owner)
            elif kind == 5:
                value, pos = _hex(m.group(5)), end
                if owner is not None:
                    value = _Sealed(value, *owner)
            elif kind == 6:
                token = m.group(6)
                value = int(token) if len(token) <= 19 and b"." not in token else _number(token)
                pos = end
            else:
                word = m.group(7)
                pos = end
                if word == b"R":
                    items = stack[-1][1] if stack else []
                    if len(items) >= 2 and type(items[-1]) is int and type(items[-2]) is int:
                        gen = items.pop()
                        items[-1] = Ref(items[-1], gen)
                    continue
                if word in _KEYWORDS:
                    value = _KEYWORDS[word]
                elif word in _STOPS:
                    self.stop = word
                    return self._close(stack), m.start()
                else:
                    continue            # an operator or junk: not part of a value
            if not stack:
                if type(value) is int:
                    ref = self._reference(value, pos, size)
                    if ref is not None:
                        return ref
                return value, pos
            stack[-1][1].append(value)

    def _reference(self, num: int, pos: int, limit: int):
        """`num gen R` at the top level: the reference and the position after it, else None."""
        m = _TOKEN.match(self.data, pos, limit)
        if m is None or m.lastindex != 6 or not m.group(6).isdigit() or len(m.group(6)) > 5:
            return None
        r = _TOKEN.match(self.data, m.end(), limit)
        if r is None or r.lastindex != 7 or r.group(7) != b"R":
            return None
        return Ref(num, int(m.group(6))), r.end()

    @staticmethod
    def _close(stack: list):
        value = _NOTHING
        while stack:
            is_dict, items = stack.pop()
            if value is not _NOTHING:
                items.append(value)
            value = _dictionary(items) if is_dict else items
        return None if value is _NOTHING else value

    def _name(self, raw: bytes) -> Name:
        name = _NAMES.get(raw)
        if name is not None:
            return name
        decoded = _NAME_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), raw) if b"#" in raw else raw
        name = Name(decoded.decode("latin-1"))
        if decoded != raw:
            if name in WATCHED:
                self.disguised.setdefault("/" + raw.decode("latin-1"), name)
            return name                 # not cached, so that every disguise is seen
        if len(_NAMES) < 8192:
            _NAMES[raw] = name
        return name


def _dictionary(items: list) -> dict:
    out = {}
    i, n = 0, len(items)
    while i < n:
        key = items[i]
        if isinstance(key, Name):
            out[key] = items[i + 1] if i + 1 < n else None
            i += 2
        else:
            i += 1                      # junk where a key should be
    return out


def _literal(data: bytes, pos: int, size: int) -> tuple[bytes, int]:
    """A (literal string), from just after its opening parenthesis, ending by size at the latest."""
    out = bytearray()
    depth = 1
    while True:
        m = _STRING_SPECIAL.search(data, pos, size)
        if m is None:
            out += data[pos:size]
            return bytes(out), size
        out += data[pos:m.start()]
        c, pos = data[m.start()], m.end()
        if c == 0x5C:                   # a backslash escape
            if pos >= size:
                return bytes(out), size
            e = data[pos]
            if 0x30 <= e <= 0x37:
                o = _OCTAL.match(data, pos, size)
                out.append(int(o.group(), 8) & 0xFF)
                pos = o.end()
            elif e == 0x0D:             # a line continued
                pos += 2 if data[pos + 1:pos + 2] == b"\n" else 1
            elif e == 0x0A:
                pos += 1
            else:
                out += _ESCAPES.get(e, data[pos:pos + 1])
                pos += 1
        elif c == 0x28:
            depth += 1
            out.append(c)
        else:
            depth -= 1
            if depth == 0:
                return bytes(out), pos
            out.append(c)


def _hex(body: bytes) -> bytes:
    digits = _NOT_HEX.sub(b"", body)
    if len(digits) % 2:
        digits += b"0"
    return bytes.fromhex(digits.decode("ascii"))


def _number(token: bytes):
    if b"." not in token:
        return int(token) if len(token) <= 19 else 0
    try:
        return float(token)
    except ValueError:
        return 0.0


def _text(raw: bytes) -> str:
    """A PDF text string or script: UTF-16 with a byte-order mark, UTF-8, or a one-byte encoding."""
    if raw[:2] == b"\xfe\xff":
        return raw[2:].decode("utf-16-be", "replace")
    if raw[:2] == b"\xff\xfe":
        return raw[2:].decode("utf-16-le", "replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


# ---------------------------------------------------------------- stream filters

_FILTERS = {"FlateDecode": "flate", "Fl": "flate", "ASCIIHexDecode": "hex", "AHx": "hex",
            "ASCII85Decode": "a85", "A85": "a85", "LZWDecode": "lzw", "LZW": "lzw",
            "RunLengthDecode": "rl", "RL": "rl", "Crypt": "crypt"}
TOO_LARGE = "too large"
UNDECRYPTED = "encryption"      # decode(): encrypted, and zscan's decryption limit for the file was reached


def _unfilter(kind: str, data: bytes, params: dict, limit: int) -> bytes:
    """One filter undone, giving at most limit + 1 bytes (so the caller can tell it was cut)."""
    if kind == "flate":
        out = _predict(_inflate(data, limit), params)
    elif kind == "lzw":
        early = params.get("EarlyChange", 1)
        out = _predict(_unlzw(data, limit, early if early in (0, 1) else 1), params)
    elif kind == "hex":
        out = _unhex(data, limit)
    elif kind == "a85":
        out = _un85(data, limit)
    else:
        out = _unrle(data, limit)
    return out[:limit + 1]


def _inflate(raw: bytes, limit: int) -> bytes:
    """zlib data, keeping what comes out before any damage; raw deflate if the header is bad."""
    best = b""
    for wbits, skip in ((15, 0), (-15, 0), (-15, 2)):
        d = zlib.decompressobj(wbits)
        out = bytearray()
        view, pos = memoryview(raw), skip
        try:
            for _ in range(1 << 20):
                if d.eof or len(out) > limit:
                    break
                if d.unconsumed_tail:
                    chunk = d.unconsumed_tail
                elif pos < len(raw):
                    chunk = view[pos:pos + (1 << 16)]
                    pos += len(chunk)
                else:
                    break
                out += d.decompress(chunk, limit + 1 - len(out))
        except zlib.error:
            pass
        if len(out) > len(best):
            best = bytes(out)
        if best:
            break
    return best


def _unhex(data: bytes, limit: int) -> bytes:
    digits = _NOT_HEX.sub(b"", data.split(b">", 1)[0])[:2 * (limit + 1)]
    if len(digits) % 2:
        digits += b"0"
    return bytes.fromhex(digits.decode("ascii"))


def _un85(data: bytes, limit: int) -> bytes:
    body = re.sub(rb"[\x00\t\n\x0c\r ]+", b"", data)
    if body.startswith(b"<~"):
        body = body[2:]
    end = body.find(b"~>")
    if end >= 0:
        body = body[:end]
    body = body[:(limit // 4 + 2) * 5]
    try:
        return base64.a85decode(body)
    except ValueError:
        pass
    out = bytearray()                   # damaged: decode up to the first bad character
    group = count = 0
    for c in body:
        if c == 0x7A and count == 0:
            out += b"\0\0\0\0"
            continue
        if not 33 <= c <= 117:
            break
        group, count = group * 85 + c - 33, count + 1
        if count == 5:
            out += (group & 0xFFFFFFFF).to_bytes(4, "big")
            group = count = 0
    if count > 1:
        for _ in range(5 - count):
            group = group * 85 + 84
        out += (group & 0xFFFFFFFF).to_bytes(4, "big")[:count - 1]
    return bytes(out)


def _unlzw(data: bytes, limit: int, early: int = 1) -> bytes:
    out = bytearray()
    table = [bytes([i]) for i in range(256)] + [b"", b""]
    width, prev, buf, bits = 9, b"", 0, 0
    for byte in data:
        buf, bits = (buf << 8) | byte, bits + 8
        while bits >= width:
            bits -= width
            code = buf >> bits
            buf &= (1 << bits) - 1
            if code == 256:             # clear the table
                del table[258:]
                width, prev = 9, b""
                continue
            if code == 257:             # end of data
                return bytes(out)
            if not prev:
                if code >= len(table):
                    return bytes(out)
                entry = table[code]
            elif code < len(table):
                entry = table[code]
                if len(table) < 4096:
                    table.append(prev + entry[:1])
            elif code == len(table):
                entry = prev + prev[:1]
                if len(table) < 4096:
                    table.append(entry)
            else:
                return bytes(out)       # damaged
            out += entry
            if len(out) > limit:
                return bytes(out)
            prev = entry
            if len(table) + early >= 1 << width and width < 12:
                width += 1
    return bytes(out)


def _unrle(data: bytes, limit: int) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    while i < n and len(out) <= limit:
        length = data[i]
        if length == 128:
            break
        if length < 128:
            out += data[i + 1:i + 2 + length]
            i += length + 2
        else:
            out += data[i + 1:i + 2] * (257 - length)
            i += 2
    return bytes(out)


def _int(value, default: int, low: int, high: int) -> int:
    return value if type(value) is int and low <= value <= high else default


def _predict(data: bytes, params: dict) -> bytes:
    """Undo a TIFF or PNG predictor (mostly used on images and cross-reference streams)."""
    predictor = params.get("Predictor", 1)
    if type(predictor) is not int or predictor < 2:
        return data
    colors = _int(params.get("Colors"), 1, 1, 32)
    bpc = _int(params.get("BitsPerComponent"), 8, 1, 16)
    columns = _int(params.get("Columns"), 1, 1, 1 << 20)
    bpp = max(1, colors * bpc // 8)
    row = (colors * bpc * columns + 7) // 8
    if predictor == 2:
        if bpc != 8:
            return data
        out = bytearray(data)
        for start in range(0, len(out), row):
            for i in range(start + bpp, min(start + row, len(out))):
                out[i] = (out[i] + out[i - bpp]) & 0xFF
        return bytes(out)
    if row > len(data):                 # not even one row: damaged, or rows absurdly wide
        return data
    out = bytearray()
    prev = bytearray(row)
    for start in range(0, len(data), row + 1):
        kind = data[start]
        cur = bytearray(data[start + 1:start + 1 + row])
        cur += bytes(row - len(cur))
        if kind == 1:
            for i in range(bpp, row):
                cur[i] = (cur[i] + cur[i - bpp]) & 0xFF
        elif kind == 2:
            cur = bytearray((a + b) & 0xFF for a, b in zip(cur, prev))
        elif kind == 3:
            for i in range(row):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif kind == 4:
            for i in range(row):
                a = cur[i - bpp] if i >= bpp else 0
                b, c = prev[i], prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                cur[i] = (cur[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 0xFF
        out += cur
        prev = cur
    return bytes(out)


# ---------------------------------------------------------------- what scripts do

_SHELLCODE = re.compile(r"%u[0-9a-fA-F]{4}")
_SLED = re.compile(r"%u(0c0c|0a0a|0d0d|9090|4141|0b0b)%u\1", re.I)
_SPRAY = re.compile(r"\.length\s*<=?\s*(?:0x[0-9a-fA-F]{5,}|\d{6,})")
_EXPLOITS = [
    (re.compile(r"Collab\s*\.\s*collectEmailInfo"), "Collab.collectEmailInfo (CVE-2007-5659)"),
    (re.compile(r"Collab\s*\.\s*getIcon"), "Collab.getIcon (CVE-2009-0927)"),
    (re.compile(r"util\s*\.\s*printf\s*\(\s*['\"][^'\"]{0,20}%\d{3,}"), "util.printf with a huge width (CVE-2008-2992)"),
    (re.compile(r"media\s*\.\s*newPlayer\s*\(\s*null"), "media.newPlayer(null) (CVE-2009-4324)"),
    (re.compile(r"spell\s*\.\s*customDictionaryOpen"), "spell.customDictionaryOpen (CVE-2009-1493)"),
    (re.compile(r"\.\s*printSeps\s*\("), "printSeps (CVE-2010-4091)"),
]
_EXPORT = re.compile(r"exportDataObject\s*\(")
_EXPORT_LAUNCH = re.compile(r"exportDataObject\s*\([^;]{0,400}?nLaunch\s*:\s*[12]", re.S)
_XFA_SCRIPT = re.compile(rb"<(?:[\w-]+:)?script\b[^>]*>(.*?)</(?:[\w-]+:)?script\s*>", re.S | re.I)
_CDATA = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.S)
_UNPRINTABLE = re.compile(r"[^\t\n\r\x20-\x7e]")
_DOC_EVENTS = {"WC": "when the document closes", "WS": "before it is saved", "DS": "after it is saved",
               "WP": "before it is printed", "DP": "after it is printed"}
OPENS = "when the document opens"

# What a /Launch action starts. A command interpreter or script host, a program, or parameters to
# pass: it runs code. Another document is how manuals link to each other.
_LAUNCH_PROGRAMS = re.compile(
    r"(?:^|[\\/])(?:cmd|command|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|"
    r"bitsadmin|schtasks|wmic|forfiles|msbuild|installutil|regasm|regsvcs|cmstp|hh|conhost|explorer|"
    r"bash|sh|zsh|osascript|python[0-9.]*|perl|ruby|javaw?|curl|wget)(?:\.exe)?$", re.I)
_DOCUMENTS = {"pdf", "fdf", "xfdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf",
              "txt", "csv", "htm", "html", "xml", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "mp3",
              "mp4", "wav", "avi", "mov", "wmv", "mpg", "mpeg"}
PROGRAMS = PROGRAM_EXT
_PROGRAM_MAGIC = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                  b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
_KIND_WORDS = PROGRAM_WORDS
_TAIL_ARCHIVES = HIDDEN_ARCHIVES
_TAIL_KINDS = set(PROGRAMS) | _TAIL_ARCHIVES


def _escape(m: re.Match) -> str:
    raw = m.group().encode("utf-16-be", "surrogatepass")
    return "".join(f"\\u{raw[i] << 8 | raw[i + 1]:04x}" for i in range(0, len(raw), 2))


def _ascii(text: str) -> str:
    """The same JavaScript with every character outside printable ASCII written as \\uXXXX."""
    return _UNPRINTABLE.sub(_escape, text)


def _basename(name: str) -> str:
    return re.split(r"[\\/]", name.strip().strip('"'))[-1].strip()


def launch_severity(target: str, params: str) -> int:
    """4: starts a program or command; 3: opens a file of an unknown kind; 2: a web page;
    1: another document."""
    target = target.strip().strip('"')
    if re.match(r"(?i)(?:https?|ftp)://", target) and not params.strip():
        return 2
    base = _basename(target).lower().rstrip(" .")
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    if params.strip() or _LAUNCH_PROGRAMS.search(target) or mail.classify(base)[0] >= 3:
        return 4
    return 1 if ext in _DOCUMENTS else 3


# ---------------------------------------------------------------- the document

class Pdf:
    """A PDF file: its scripts, attached files and hidden data as members, then its warning signs."""

    def __init__(self, data: bytes):
        self.data = data
        self.disguised: dict[str, str] = {}
        self.objects: dict[int, object] = {}      # object number -> the definition used
        self.defined: list[tuple[int, object]] = []   # every definition, in the order found
        self.trailers: list[dict] = []
        self.encrypted = False
        self.sealed = False                       # strings are kept as stored, to decrypt when read
        self.crypt: pdfcrypt.Decryptor | None = None
        self.locked = ""                          # why an encrypted document can't be decrypted
        self.decrypted = 0                        # bytes of streams decrypted
        self.max_decrypt = MAX_DECRYPT
        self.passwords: tuple[str, ...] = ()      # what the message carrying the document gives
        self.opened = False
        self.work = 0
        self.notes: list[str] = []                # what could not be checked
        self.found: list[Finding] = []            # the document's own warning signs
        self.attachments: list[str] = []          # member names of the files a reader lists as attached
        self.parts: list[str] = []                # ... and of the other embedded files (media, 3D)
        self.files: list[tuple[str, Stream, bool]] = []   # (name, stream, listed as an attachment)
        self.script = b""
        self.commands: list[str] = []             # /Launch command lines with parameters
        self.hidden: list[tuple[int, Stream, str]] = []   # programs hidden in streams
        self.tail = b""
        self._found: dict[bytes, tuple[int, int]] = {}
        self.swallowed: list[tuple[int, int]] = []      # objects that took in object headers after them

    # ------------------------------------------------------------ members

    def members(self, budget: Budget) -> Iterator[Member]:
        self.opened = True
        self.passwords = budget.passwords
        try:
            self._load()
            self._analyse()
        except Exception as e:  # noqa: BLE001 - hostile file: report what was found so far
            self.notes.append(f"PDF unreadable from here on ({type(e).__name__}: {e})")
        yield from self._members(budget)

    def _members(self, budget: Budget) -> Iterator[Member]:
        lim = budget.limits
        seen: dict[str, int] = {}
        count = 0

        def emit(name: str, data: bytes | None, why: str = "") -> Member:
            nonlocal count
            count += 1
            if data is None:
                return Member(name, note=why)
            if len(data) > lim.max_member_bytes or not budget.take(len(data)):
                return Member(name, note="too large or archive size budget used up, skipped")
            return Member(name, data)

        for note in self.notes:
            yield Member("", note=note)
        for name, stream, listed in self.files:
            if count >= lim.max_members:
                yield Member("", note=f"more than {lim.max_members} attached files: the rest were not scanned")
                return
            label = mail._unique(name, seen)
            (self.attachments if listed else self.parts).append(label)
            if self.locked:
                yield emit(label, None, f"encrypted ({self.locked}), not read")
                continue
            raw, why = self.decode(stream, lim.max_member_bytes)
            if why == TOO_LARGE:
                yield emit(label, None, "too large, skipped")
            elif why == UNDECRYPTED:
                yield emit(label, None, f"encrypted, not read: {self._limit_reached()}")
            elif why:
                yield emit(label, None, f"stored with {why}, which zscan cannot unpack")
            else:
                yield emit(label, raw)
        if self.script:
            yield emit(mail._unique("javascript.js", seen), self.script)
        for i, command in enumerate(self.commands, 1):
            yield emit(mail._unique(f"launch-{i}.txt", seen), command.encode("utf-8", "replace"))
        for num, stream, kind in self.hidden:
            raw, why = self.decode(stream, lim.max_member_bytes)
            name = mail._unique(f"object-{num}{PROGRAMS[kind]}", seen)
            if why == UNDECRYPTED:
                yield emit(name, None, f"encrypted, not read: {self._limit_reached()}")
            else:
                yield emit(name, raw) if not why else emit(name, None, "too large, skipped")
        if self.tail:
            kind = detect_type(self.tail)
            ext = PROGRAMS.get(kind) or (f".{kind}" if kind in _TAIL_ARCHIVES else ".bin")
            yield emit(mail._unique(f"after-end-of-file{ext}", seen), self.tail)

    def findings(self, path: str, children: list) -> list[Finding]:
        """The document's warning signs, with the risky files it carries (children: member reports)."""
        if not self.opened:
            return []
        kinds = mail.risky_attachments(path, self.attachments, children)
        # A rich-media part is not offered to the user to open, so its name (a player's .js) says
        # little; what it is still counts.
        for what, (severity, names) in mail.risky_attachments(path, self.parts, children, by_name=False).items():
            kinds.setdefault(what, (severity, []))[1].extend(names)
        return self.found + mail.attachment_findings(SOURCE, "PDF attachment", kinds, ATTACHMENT)

    # ------------------------------------------------------------ objects

    def resolve(self, value):
        for _ in range(32):
            if not isinstance(value, Ref):
                return value
            num = value.num
            value = self.objects.get(num)
            if isinstance(value, _Packed):      # read it now that something points at it
                try:
                    value, _ = value.parser.parse(value.pos, value.end)
                except _Malformed:
                    value = None
                self.objects[num] = value
        return None

    def _bare(self, value):
        """A value as stored, references followed: strings not decrypted (the encryption settings
        and the /ID are the strings of an encrypted document that are not encrypted)."""
        value = self.resolve(value)
        return value.raw if isinstance(value, _Sealed) else value

    def _plain(self, value):
        """A string as the document means it, decrypted; None if it can't be. Other values as they are."""
        if not isinstance(value, _Sealed):
            return value
        if self.crypt is None:
            return None if self.encrypted else value.raw
        try:
            return self.crypt.string(value.raw, value.num, value.gen)
        except Exception:  # noqa: BLE001 - hostile data
            return None

    def _open(self) -> None:
        """Opens an encrypted document with the empty password, as a PDF reader does first, or
        sets self.locked to why that doesn't work."""
        ids = [self._bare(t.get("ID")) for t in self.trailers]
        firsts = [self._bare(i[0]) for i in ids if isinstance(i, list) and i]
        any_id = next((f for f in firsts if isinstance(f, bytes)), b"")
        reason, tried = "damaged settings", set()
        for t, first in zip(reversed(self.trailers), reversed(ids)):    # the latest update first
            encrypt = self._bare(t.get("Encrypt"))
            first = self._bare(first[0]) if isinstance(first, list) and first else any_id
            if encrypt is None or (id(encrypt), first) in tried or len(tried) >= 8:
                continue
            tried.add((id(encrypt), first))
            try:
                self.crypt = pdfcrypt.open_document(encrypt, first, self._bare, self.passwords)
            except pdfcrypt.Locked as e:
                reason = str(e)
                continue
            except Exception:  # noqa: BLE001 - hostile settings
                continue
            if not ciphers.fast():
                self.max_decrypt = MAX_DECRYPT_PLAIN
            if self.crypt.password:
                self.found.append(Finding(SOURCE, UNLOCKED, 1, f'with the password "{self.crypt.password}"'))
            return
        self.locked = reason

    def _limit_reached(self) -> str:
        def size(n: int) -> str:
            return f"{n >> 20} MiB" if n >= 1 << 20 else f"{n >> 10} KiB"
        note = f"zscan decrypts at most {size(self.max_decrypt)} of one PDF"
        return note + ("" if ciphers.fast() else f" ({size(MAX_DECRYPT)} with the cryptography package installed)")

    def _load(self) -> None:
        # The strings of an encrypted document are encrypted with the key of their object, so they
        # are kept as stored until something reads them. Whether it is encrypted shows only at the
        # end (in its trailer), so look for the word first, and read the objects again if the
        # trailer has it written another way (with escape codes).
        self.sealed = b"/Encrypt" in self.data
        self._read_body()
        if self.encrypted and not self.sealed:
            self.objects, self.defined, self.trailers, self.swallowed = {}, [], [], []
            self.notes.clear()
            self.work = 0
            self.sealed = True
            self._read_body()
        if self.encrypted:
            self._open()
        packed = [v for _, v in self.defined if isinstance(v, Stream) and v.info.get("Type") == "ObjStm"]
        if self.locked:
            if packed:
                self.notes.append(f"encrypted ({self.locked}): the {len(packed)} compressed object stream(s) "
                                  "could not be read")
            return
        for stream in packed:
            if len(self.defined) >= MAX_OBJECTS:
                break
            self._object_stream(stream)

    def _read_body(self) -> None:
        """Reads the objects in the file body and the trailers."""
        data = self.data
        parser = _Parser(data, self.disguised)
        starts: set[int] = set()
        pos = 0
        while True:
            m = _OBJECT.search(data, pos)
            if m is None:
                break
            if len(starts) >= MAX_OBJECTS:
                self.notes.append(f"more than {MAX_OBJECTS:,} objects: the rest were not checked")
                break
            starts.add(m.start())
            pos = self._read(parser, m)
        for _, v in self.defined:
            if isinstance(v, Stream) and isinstance(v.info.get("Length"), Ref):
                end = self._length_end(v.info["Length"], v.start)    # its /Length object came later
                if end > v.end:
                    v.end = end
        # Object headers inside a stream's data (an attached PDF stored uncompressed, or objects
        # that a /Length taking them in hides from a reader like this one) or inside a string never
        # closed. A PDF reader still finds the ones the cross-reference tables point at, so read those.
        covered = _Spans([(v.start, v.end) for _, v in self.defined
                          if isinstance(v, Stream) and self._header_in(v.start, v.end)] + self.swallowed)
        if covered.spans:
            for at in sorted(self._xref_offsets()):
                if len(starts) >= MAX_OBJECTS:
                    break
                m = _OBJECT.match(data, _SPACE.match(data, at).end()) if covered.covers(at) else None
                if m is not None and m.start() not in starts:
                    starts.add(m.start())
                    self._read(parser, m, keep=True)
        inside = _Spans((v.start, v.end) for _, v in self.defined if isinstance(v, Stream))
        found = list(_TRAILER.finditer(data))
        parser.owner = None                     # a trailer's strings (its /ID) are not encrypted
        for i, m in enumerate(found):
            if inside.covers(m.start()):
                continue                    # an attached PDF's own trailer
            try:
                value, _ = parser.parse(m.end() - 2, found[i + 1].start() if i + 1 < len(found) else -1)
            except _Malformed:
                continue
            if isinstance(value, dict):
                self.trailers.append(value)
        self.trailers += [v.info for _, v in self.defined if isinstance(v, Stream) and v.info.get("Type") == "XRef"]
        self.encrypted = any(t.get("Encrypt") is not None for t in self.trailers)

    def _read(self, parser: _Parser, m: re.Match, keep: bool = False) -> int:
        """Reads the object whose header m found, and gives where the next one may start. keep: an
        object already read under the same number stays the one used."""
        num, gen = int(m.group(1)), int(m.group(2))
        parser.owner = (num, gen) if self.sealed else None
        try:
            # A string never closed would run on through the objects after it: read no further
            # than the first object that follows an "endobj".
            value, end = parser.parse(m.end(), self._boundary(m.end()))
        except _Malformed:
            return m.end()
        pos = end
        if parser.stop == b"obj":
            pos = max(m.end(), end - 64)          # the next object begins inside this one: it was cut short
        elif isinstance(value, dict) and (found := self._stream(value, end)) is not None:
            value, pos = found
            value.num, value.gen = num, gen
        elif self._header_in(m.end(), end):
            self.swallowed.append((m.end(), end))   # a string never closed took in the objects after it
        self.defined.append((num, value))
        if not keep or num not in self.objects:
            self.objects[num] = value
        return pos

    def _find(self, word: bytes, start: int) -> int:
        """data.find(word, start), remembering the last answer: the reading goes forward, so a
        file with thousands of objects that never end costs one search, not thousands."""
        last_start, last = self._found.get(word, (-1, -1))
        if 0 <= last_start <= start and (last < 0 or start <= last):
            return last
        at = self.data.find(word, start)
        self._found[word] = (start, at)
        return at

    def _boundary(self, start: int) -> int:
        """Where the object whose body begins at start must end: at the first object header after
        the next "endobj" (-1: the end of the file)."""
        end = self._find(b"endobj", start)
        if end < 0:
            return -1
        k = end
        while True:
            k = self._find(b"obj", k + 6)
            if k < 0:
                return -1
            m = _OBJECT.search(self.data, max(end + 6, k - 64), k + 4)
            if m is not None:
                return m.start()
            k -= 3

    def _header_in(self, start: int, end: int) -> bool:
        """Whether an object header ("12 0 obj") lies in data[start:end]. ("obj" is rare in
        compressed data, so look for that first.)"""
        data, k = self.data, start
        while True:
            k = data.find(b"obj", k, end)
            if k < 0:
                return False
            if _OBJECT.search(data, max(start, k - 64), min(end, k + 4)):
                return True
            k += 3

    def _xref_offsets(self) -> set[int]:
        """Where the cross-reference tables and streams say the objects are."""
        data, out = self.data, set()
        heads = [m.end() for m in _XREF.finditer(data)][:1000]
        for i, head in enumerate(heads):
            limit = heads[i + 1] if i + 1 < len(heads) else len(data)
            stop = data.find(b"trailer", head, limit)
            out.update(int(e.group(1)) for e in _XREF_ENTRY.finditer(data, head, limit if stop < 0 else stop))
        for _, v in self.defined:
            if not isinstance(v, Stream) or v.info.get("Type") != "XRef":
                continue
            widths = self.resolve(v.info.get("W"))
            if not (isinstance(widths, list) and len(widths) == 3
                    and all(type(w) is int and 0 <= w <= 8 for w in widths) and widths[1]):
                continue
            w1, w2, w3 = widths
            size, raw = w1 + w2 + w3, self._work(v, MAX_WORK) or b""
            for i in range(0, len(raw) - size + 1, size):
                if not w1 or int.from_bytes(raw[i:i + w1], "big") == 1:      # 1: an object in the file body
                    out.add(int.from_bytes(raw[i + w1:i + w1 + w2], "big"))
        return out

    def _stream(self, info: dict, pos: int):
        """(Stream, position after it) if the dictionary at pos starts a stream, else None."""
        data = self.data
        p = _GAP.match(data, pos).end()
        if not data.startswith(b"stream", p):
            return None
        start = p + 6
        if data.startswith(b"\r\n", start):
            start += 2
        elif data[start:start + 1] in (b"\n", b"\r"):
            start += 1
        end = self._length_end(info.get("Length"), start)
        if end >= 0:
            k = _SPACE.match(data, end).end()
        else:                           # no usable /Length (yet): the data ends at "endstream"
            k = self._endstream(start)
            end = len(data) if k < 0 else k
            if end > start and data[end - 1] == 0x0A:
                end -= 1
            if end > start and data[end - 1] == 0x0D:
                end -= 1
        # With no "endstream" at all, the objects after it are still read.
        return Stream(info, start, end), (start if k < 0 else k + 9)

    def _length_end(self, length, start: int) -> int:
        """Where the data ends by the stream's /Length, if "endstream" is really there; else -1."""
        length = self.resolve(length)
        if type(length) is int and 0 <= length <= len(self.data) - start:
            if self.data.startswith(b"endstream", _SPACE.match(self.data, start + length).end()):
                return start + length
        return -1

    def _endstream(self, start: int) -> int:
        """The first "endstream" that "endobj" follows, or else the first one at all."""
        data = self.data
        first = k = self._find(b"endstream", start)
        for _ in range(16):
            if k < 0:
                break
            if data.startswith(b"endobj", _SPACE.match(data, k + 9).end()):
                return k
            k = data.find(b"endstream", k + 9)
        return first

    def _object_stream(self, stream: Stream) -> None:
        """The objects packed into an object stream (/Type /ObjStm), where most of a modern PDF lives."""
        count, first = self.resolve(stream.info.get("N")), self.resolve(stream.info.get("First"))
        if type(count) is not int or type(first) is not int or count <= 0 or first < 0:
            return
        raw = self._work(stream, MAX_WORK) or b""
        numbers = [int(x) for x in re.findall(rb"\d{1,12}", raw[:first])[:2 * count]]
        pairs = [(numbers[i], first + numbers[i + 1]) for i in range(0, len(numbers) - 1, 2)]
        starts = sorted({at for _, at in pairs} | {len(raw)})
        ends = dict(zip(starts, starts[1:]))
        parser = _Parser(raw, self.disguised)
        for num, at in pairs:
            if at >= len(raw):
                continue
            known = num in self.objects             # an object in the file body wins
            if not _WORTH_READING.search(raw, at, ends[at]):
                # Links, outlines, fonts...: most of a big document. Read only if something points here.
                if not known:
                    self.objects[num] = _Packed(parser, at, ends[at])
                continue
            try:
                value, _ = parser.parse(at, ends[at])
            except _Malformed:
                continue
            self.defined.append((num, value))
            if not known:
                self.objects[num] = value

    def _filters(self, stream: Stream) -> tuple[list, list]:
        """The stream's /Filter entries and their /DecodeParms, as lists."""
        filters = self.resolve(stream.info.get("Filter"))
        params = self.resolve(stream.info.get("DecodeParms", stream.info.get("DP")))
        if isinstance(filters, str):
            return [filters], [params]
        if isinstance(filters, list):
            return filters, params if isinstance(params, list) else [params]
        return [], []

    def _method(self, stream: Stream, filters: list, params: list) -> str:
        """How the stream's data is encrypted (pdfcrypt.IDENTITY: it isn't, or can't be decrypted)."""
        crypt = self.crypt
        if crypt is None:
            return pdfcrypt.IDENTITY
        kind = stream.info.get("Type")
        if kind == "XRef" or (kind == "Metadata" and not crypt.metadata):
            return pdfcrypt.IDENTITY
        if filters and self.resolve(filters[0]) == "Crypt":       # its own crypt filter
            p = self.resolve(params[0]) if params else None
            return crypt.method(self.resolve(p.get("Name")) if isinstance(p, dict) else None)
        return crypt.files if kind == "EmbeddedFile" else crypt.streams

    def _decrypt(self, stream: Stream, data: bytes, method: str, prefix: int):
        """The stream's data decrypted (only its first prefix bytes if prefix >= 0), or None when
        that would take the file past zscan's decryption limit."""
        whole = prefix < 0 or prefix >= len(data)
        if not whole:
            data = data[:prefix]
        if self.decrypted + len(data) > self.max_decrypt:
            note = f"encrypted: some of it was not checked, because {self._limit_reached()}"
            if note not in self.notes:
                self.notes.append(note)
            return None
        self.decrypted += len(data)
        try:
            return self.crypt.open(data, stream.num, stream.gen, method, whole)
        except Exception:  # noqa: BLE001 - hostile data
            return b""

    def decode(self, stream: Stream, limit: int, prefix: int = -1) -> tuple[bytes, str]:
        """The stream's data with its filters undone, up to limit bytes, and why that is not all of
        it ("" when it is): TOO_LARGE, UNDECRYPTED, or a filter zscan can't undo (an image codec).
        prefix: decrypt only that many bytes of an encrypted stream (to look at its beginning)."""
        data = self.data[stream.start:stream.end]
        filters, params = self._filters(stream)
        if len(filters) > MAX_FILTERS:
            return b"", f"{len(filters)} filters"
        method = self._method(stream, filters, params)
        if method != pdfcrypt.IDENTITY:
            if prefix < 0 and all(self.resolve(f) == "Crypt" for f in filters):
                prefix = limit + 48             # not compressed: no more than the limit lets through
            data = self._decrypt(stream, data, method, prefix)
            if data is None:
                return b"", UNDECRYPTED
        for i, f in enumerate(filters):
            f = self.resolve(f)
            kind = _FILTERS.get(f) if isinstance(f, str) else None
            if kind is None:
                return data[:limit], f"/{f}" if isinstance(f, str) else "an unknown filter"
            if kind == "crypt":
                continue
            p = self.resolve(params[i]) if i < len(params) else None
            data = _unfilter(kind, data, p if isinstance(p, dict) else {}, limit)
            if len(data) > limit:
                return data[:limit], TOO_LARGE
        if len(data) > limit:
            return data[:limit], TOO_LARGE
        return data, ""

    def _work(self, stream: Stream, limit: int) -> bytes:
        """A stream unpacked for the reader's own use, within MAX_WORK for the whole file."""
        room = MAX_WORK - self.work
        if room <= 0:
            if not any(n.startswith("too much compressed") for n in self.notes):
                self.notes.append("too much compressed data: some streams were not unpacked")
            return b""
        raw, why = self.decode(stream, min(limit, room))
        self.work += len(raw)
        return None if why == UNDECRYPTED else raw

    def _head(self, stream: Stream, n: int) -> bytes:
        """The first n bytes of the stream's data with its filters undone, decrypting no more of an
        encrypted stream than that takes."""
        filters, params = self._filters(stream)
        if self._method(stream, filters, params) == pdfcrypt.IDENTITY:
            return self.decode(stream, n)[0]
        size, take = stream.end - stream.start, 256
        while True:
            head, why = self.decode(stream, n, take if take < size else -1)
            if len(head) >= n or take >= size or why == UNDECRYPTED:
                return head[:n]
            take *= 4

    def _predicted(self, stream: Stream) -> bool:
        """Whether a predictor (PNG or TIFF) is undone after a filter: rows, not bytes, come out."""
        for p in map(self.resolve, self._filters(stream)[1]):
            if isinstance(p, dict) and type(self.resolve(p.get("Predictor"))) is int and self.resolve(p["Predictor"]) >= 2:
                return True
        return False

    def _string(self, value) -> str:
        value = self._plain(self.resolve(value))
        return _text(value) if isinstance(value, bytes) else ""

    def _file_name(self, value) -> str:
        """The file a file specification names: a string, or a dictionary with /UF, /F..."""
        value = self.resolve(value)
        if isinstance(value, dict):
            for key in ("UF", "F", "Unix", "Mac", "DOS"):
                name = self._string(value.get(key))
                if name:
                    return name
            return ""
        return self._string(value)

    def _name_tree(self, node) -> list:
        """The values in a name tree (/Names [key value ...] and /Kids)."""
        out, todo, seen = [], [node], set()
        while todo and len(seen) < 100_000:
            n = self.resolve(todo.pop())
            if not isinstance(n, dict) or id(n) in seen:
                continue
            seen.add(id(n))
            names = self.resolve(n.get("Names"))
            if isinstance(names, list):
                out += names[1::2]
            kids = self.resolve(n.get("Kids"))
            if isinstance(kids, list):
                todo += kids
        return out

    # ------------------------------------------------------------ what the document does

    def _analyse(self) -> None:
        scripts, launches, filespecs, catalogs, page_actions, forms, shown = [], [], [], [], [], [], []
        annotations, media, media_trees = [], [], []
        rich = nodes = 0
        for num, top in self.defined:
            todo = [top.info if isinstance(top, Stream) else top]
            while todo:
                v = todo.pop()
                nodes += 1
                if isinstance(v, dict):
                    if "JS" in v:
                        scripts.append((num, v))
                    if v.get("S") == "Launch":
                        launches.append(v)
                    if "EF" in v:
                        filespecs.append(v)
                    kind = v.get("Type")
                    if kind == "Catalog":
                        catalogs.append(v)
                    elif kind == "Page" and "AA" in v:
                        page_actions.append(v["AA"])
                    if "XFA" in v:
                        forms.append(v)
                    subtype = v.get("Subtype")
                    if subtype == "RichMedia" or "RichMediaContent" in v:
                        rich += 1
                    elif subtype == "FileAttachment":
                        annotations.append(v)
                    if "Assets" in v:                 # rich media's files: players, clips, 3D scripts
                        media_trees.append(v["Assets"])
                    for key in ("Asset", "Scripts"):
                        if key in v:
                            media.append(v[key])
                    if v.get("S") == "MCD":           # a media clip's file
                        media.append(v.get("D"))
                    todo += [x for x in v.values() if isinstance(x, (dict, list))]
                elif isinstance(v, list):
                    todo += [x for x in v if isinstance(x, (dict, list))]
            if nodes > MAX_NODES:
                self.notes.append("too many objects to look at: the rest were not checked")
                break
        for t in self.trailers:
            root = self.resolve(t.get("Root"))
            if isinstance(root, dict) and all(root is not c for c in catalogs):
                catalogs.append(root)
        when, automatic = self._automatic(catalogs, page_actions)
        self._scripts(scripts, forms, when)
        self._launches(launches, when)
        self._automatic_links(automatic)
        # The attached files a reader lists (and a script can save): the document's EmbeddedFiles,
        # file attachment annotations, and files that a launch action opens. Rich media's own files
        # don't count when the only annotation showing them is hidden (LaTeX's media9 does that).
        for tree in media_trees:
            media += self._name_tree(tree)
        parts = set()
        for value in map(self.resolve, media):
            for spec in map(self.resolve, value if isinstance(value, list) else [value]):
                if isinstance(spec, dict):
                    parts.add(id(spec))
        for a in annotations:
            spec, flags = self.resolve(a.get("FS")), self.resolve(a.get("F"))
            hidden = isinstance(flags, int) and flags & 0x23     # invisible, hidden or never viewed
            if isinstance(spec, dict) and not (hidden and id(spec) in parts):
                shown.append(spec)
        for cat in catalogs:
            names = self.resolve(cat.get("Names"))
            if isinstance(names, dict):
                shown += self._name_tree(names.get("EmbeddedFiles"))
        shown += [a.get("F") for a in launches]
        listed = {id(spec) for spec in map(self.resolve, shown) if isinstance(spec, dict)}
        self._attached(filespecs, {id(p) for form in forms for p in self._xfa_parts(form)}, listed)
        self._hidden()
        if rich:
            self.found.append(Finding(SOURCE, "PDF with Flash or other rich media", 2,
                                      f"{rich} item(s); old readers' Flash player was a common way in"))
        if self.disguised:
            shown = ", ".join(f"{raw} (/{name})" for raw, name in list(self.disguised.items())[:3])
            self.found.append(Finding(SOURCE, "PDF keywords disguised with escape codes", 3,
                                      f"{shown}: hides them from text searches"))

    def _automatic(self, catalogs: list, page_actions: list) -> tuple[dict, list]:
        """The actions that run without a click: {id(action): when}, and the actions themselves."""
        when: dict[int, str] = {}
        automatic: list[tuple[dict, str]] = []

        def chain(start, label: str) -> None:
            todo = [start]
            for _ in range(1000):
                if not todo:
                    return
                a = self.resolve(todo.pop())
                if isinstance(a, list):
                    todo += a
                elif isinstance(a, dict) and id(a) not in when:
                    when[id(a)] = label
                    automatic.append((a, label))
                    if "Next" in a:
                        todo.append(a["Next"])

        for cat in catalogs:
            opening = self.resolve(cat.get("OpenAction"))
            if isinstance(opening, dict):         # (an array is a place to open at, not an action)
                chain(opening, OPENS)
            events = self.resolve(cat.get("AA"))
            if isinstance(events, dict):
                for key, action in events.items():
                    chain(action, _DOC_EVENTS.get(key, "on a document event"))
            names = self.resolve(cat.get("Names"))
            if isinstance(names, dict):           # document-level scripts run as the document opens
                for action in self._name_tree(names.get("JavaScript")):
                    chain(action, OPENS)
        for events in page_actions:
            events = self.resolve(events)
            if isinstance(events, dict):
                for key, action in events.items():
                    chain(action, "when a page opens" if key == "O" else "when a page closes")
        return when, automatic

    def _scripts(self, scripts: list, forms: list, when: dict) -> None:
        texts, runs, unreadable = [], [], 0
        for num, action in scripts:
            label = when.get(id(action), "")
            if label:
                runs.append(label)
            code = self._script(action.get("JS"))
            if code is None:
                unreadable += 1
            elif code.strip():
                texts.append((f"object {num}" + (f", runs {label}" if label else ""), code))
        for form in forms:
            parts = self._xfa_parts(form)
            if self.locked:
                unreadable += len(parts)
                continue
            pieces = [self._work(p, MAX_SCRIPT) for p in parts]
            unreadable += pieces.count(None)
            xml = b"".join(x for x in pieces if x)
            for m in _XFA_SCRIPT.finditer(xml[:MAX_SCRIPT]):
                code = _text(m.group(1))
                code = _CDATA.sub(r"\1", code) if "<![CDATA[" in code else html.unescape(code)
                if code.strip():
                    texts.append(("XFA form script", code))
        if unreadable:
            why = self.locked or self._limit_reached()
            self.notes.append(f"encrypted ({why}): {unreadable} script(s) could not be read")
        pieces, seen = [], set()
        for heading, code in texts:
            code = code.strip()
            if code not in seen:
                seen.add(code)
                pieces.append(f"// {heading}\n{code}\n")
        if not pieces and not unreadable:
            return                      # no scripts, or only empty ones
        js = "\n".join(pieces)
        self.script = _ascii(js).encode("ascii")
        count = f"{len(pieces)} script(s)" if pieces else f"{unreadable} encrypted script(s)"
        if runs:
            first = OPENS if OPENS in runs else runs[0]
            self.found.append(Finding(SOURCE, "PDF runs JavaScript automatically", 2, f"{count}; one runs {first}"))
        else:
            self.found.append(Finding(SOURCE, "PDF contains JavaScript", 1, f"{count}, run by form fields or links"))
        n = len(_SHELLCODE.findall(js))
        if n >= SHELLCODE_ESCAPES or _SLED.search(js):
            self.found.append(Finding(SOURCE, "PDF script carries shellcode", 4,
                                      f"{n} %u escapes: machine code unpacked with unescape()"))
        if _SPRAY.search(js):
            self.found.append(Finding(SOURCE, "PDF script fills memory with copies of a string (heap spray)", 3,
                                      "how exploits place their code where a memory bug will run it"))
        exploits = [label for rx, label in _EXPLOITS if rx.search(js)]
        if exploits:
            self.found.append(Finding(SOURCE, "PDF script calls a Reader function known from exploits", 3,
                                      ", ".join(exploits)))
        if _EXPORT_LAUNCH.search(js):
            self.found.append(Finding(SOURCE, "PDF script saves an attached file and opens it", 4,
                                      "exportDataObject with nLaunch"))
        elif _EXPORT.search(js):
            self.found.append(Finding(SOURCE, "PDF script saves an attached file", 2, "exportDataObject"))

    def _xfa_parts(self, form: dict) -> list[Stream]:
        """The streams of an XFA form: one, or [name stream name stream ...]."""
        xfa = self.resolve(form.get("XFA"))
        parts = [xfa] if isinstance(xfa, Stream) else [self.resolve(x) for x in xfa] if isinstance(xfa, list) else []
        return [p for p in parts if isinstance(p, Stream)]

    def _script(self, value):
        """A /JS entry's code: "" if there is none, None if it can't be read (encrypted)."""
        value = self.resolve(value)
        if isinstance(value, Stream):
            code = None if self.locked else self._work(value, MAX_SCRIPT)
        elif isinstance(value, (bytes, _Sealed)):
            code = self._plain(value)
        else:
            return ""
        return None if code is None else _text(code)

    def _launches(self, launches: list, when: dict) -> None:
        kinds: dict[int, list[str]] = {}
        opening = False
        for action in launches:
            target, params = self._launch_target(action)
            if self.locked:
                severity, shown = 3, "its target is encrypted"
            else:
                severity = launch_severity(target, params)
                shown = mail._short(f"{target} {params}".strip()) or "no target"
                if params.strip() and severity == 4:
                    self.commands.append(f"{target} {params}".strip())
            opening = opening or when.get(id(action)) == OPENS
            kinds.setdefault(severity, []).append(shown)
        titles = {4: "PDF starts a program", 3: "PDF opens a file of an unknown kind",
                  2: "PDF opens a web page through a launch action", 1: "PDF opens another document"}
        for severity, shown in sorted(kinds.items(), reverse=True):
            unique = list(dict.fromkeys(shown))
            detail = "; ".join(unique[:3]) + (f" and {len(unique) - 3} more" if len(unique) > 3 else "")
            if opening and severity >= 3:
                detail += f" ({OPENS})"
            self.found.append(Finding(SOURCE, titles[severity], severity, detail))

    def _launch_target(self, action: dict) -> tuple[str, str]:
        win = self.resolve(action.get("Win"))
        if isinstance(win, dict):
            target = self._file_name(win.get("F"))
            if target:
                return target, self._string(win.get("P"))
        for key in ("F", "Unix", "Mac"):
            target = self._file_name(action.get(key))
            if target:
                return target, ""
        return "", ""

    def _automatic_links(self, automatic: list) -> None:
        pages, forms = [], []
        unknown = "(encrypted)" if self.locked else "(no address)"
        for action, label in automatic:
            if label != OPENS:
                continue
            kind = action.get("S")
            if kind == "URI":
                pages.append(mail._short(self._string(action.get("URI"))) or unknown)
            elif kind == "SubmitForm":
                forms.append(mail._short(self._file_name(action.get("F"))) or unknown)
        if pages:
            self.found.append(Finding(SOURCE, "PDF opens a web page when opened", 2, "; ".join(pages[:3])))
        if forms:
            self.found.append(Finding(SOURCE, "PDF sends its form when opened", 2, "; ".join(forms[:3])))

    def _attached(self, filespecs: list, form_parts: set, listed: set) -> None:
        """The files embedded in the document (/EmbeddedFile streams), with the names it shows, and
        whether a reader lists them as attachments. The others are parts of 3D models and rich media
        (media players, their scripts), or of an XFA form, which some form makers mark the same way;
        those are judged by what they contain, not by their names."""
        taken: set[int] = set(form_parts)
        for spec in filespecs:
            files = self.resolve(spec.get("EF"))
            if not isinstance(files, dict):
                continue
            name = _basename(self._file_name(spec))
            for key in ("UF", "F", "DOS", "Mac", "Unix"):
                stream = self.resolve(files.get(key))
                if isinstance(stream, Stream) and id(stream) not in taken:
                    taken.add(id(stream))
                    self.files.append((mail._clean(name) or f"attachment-{stream.num}", stream, id(spec) in listed))
        for _, v in self.defined:
            if isinstance(v, Stream) and v.info.get("Type") == "EmbeddedFile" and id(v) not in taken:
                taken.add(id(v))
                self.files.append((f"attachment-{v.num}", v, False))

    def _after_end(self) -> bytes:
        """What follows the document: from the first %%EOF that a program or archive follows (an
        archive added after the document can hold PDFs, and their %%EOF lines, of its own), else from
        the last %%EOF (a document updated later has one at the end of every update)."""
        data, start = self.data, -1
        for i, m in enumerate(_EOF.finditer(data)):
            start = _BLANK.match(data, m.end()).end()
            if (i < 1000 and data[start:start + 1] not in b"0123456789%"
                    and detect_type(data[start:start + 65536]) in _TAIL_KINDS):
                break
        return data[start:] if start >= 0 else b""

    def _hidden(self) -> None:
        """Programs stored in streams that are not attachments (where only an exploit would look),
        and whatever follows the end of the document."""
        if not self.locked:
            attached = {id(s) for _, s, _ in self.files}
            for num, v in self.defined:
                if (not isinstance(v, Stream) or id(v) in attached
                        or v.info.get("Type") in ("ObjStm", "XRef", "EmbeddedFile", "Metadata")):
                    continue
                if self.crypt is None:
                    head, _ = self.decode(v, SNIFF)
                else:                       # decrypt only the start of each stream, unless a program begins there
                    head = self._head(v, SNIFF if self._predicted(v) else 8)
                    if head.startswith(_PROGRAM_MAGIC) and len(head) < SNIFF:
                        head = self._head(v, SNIFF)
                kind = detect_type(head) if head.startswith(_PROGRAM_MAGIC) else ""
                if kind in PROGRAMS:
                    self.hidden.append((num, v, kind))
            if self.hidden:
                shown = ", ".join(f"object {num} ({_KIND_WORDS[kind]})" for num, _, kind in self.hidden[:3])
                self.found.append(Finding(SOURCE, "Program hidden inside the PDF", 4,
                                          f"{shown}: not an attachment, so only an exploit would use it"))
        tail = self._after_end()
        if len(tail.rstrip(b"\x00\t\n\x0c\r ")) < MIN_TAIL:
            return
        self.tail = tail
        kind = detect_type(tail)
        size = f"{len(tail) / 2**20:.1f} MiB" if len(tail) >= 2**20 else f"{-(-len(tail) // 1024)} KiB"
        if kind in PROGRAMS:
            self.found.append(Finding(SOURCE, "Program hidden after the end of the PDF", 3,
                                      f"{_KIND_WORDS[kind]}, {size}"))
        elif kind in _TAIL_ARCHIVES:
            self.found.append(Finding(SOURCE, "Archive hidden after the end of the PDF", 3, f"{kind}, {size}"))
        elif len(tail) >= 1024:
            self.found.append(Finding(SOURCE, "Data after the end of the PDF", 1, size))


_WSB = rb"[\x00\t\n\x0c\r ]"
# /Encrypt however it is written, #xx escapes and all.
_OBJECT = re.compile(rb"(?<![0-9])(\d{1,10})" + _WSB + rb"+(\d{1,5})" + _WSB + rb"+obj(?![A-Za-z0-9])")
_TRAILER = re.compile(rb"trailer" + _WSB + rb"*<<")
_EOF = re.compile(rb"%%EOF")
_XREF = re.compile(rb"(?<![A-Za-z])xref" + _WSB)
_XREF_ENTRY = re.compile(rb"(\d{10})[ \t]\d{5}[ \t]n")
_BLANK = re.compile(rb"[\t\n\x0c\r ]*")
# What makes an object in an object stream worth reading straight away: the keys the checks look
# for, and names written with #xx escapes.
_WORTH_READING = re.compile(rb"/(?:(?:JS|Launch|EF|Catalog|AA|XFA|FileAttachment|Assets?|Scripts|MCD)"
                            rb"(?![A-Za-z0-9])|RichMedia)"
                            rb"|#[0-9A-Fa-f]{2}")
