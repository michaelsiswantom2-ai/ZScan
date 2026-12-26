"""Mac installer packages (.pkg, .mpkg) and other xar archives, with the cpio archives inside them.

A flat .pkg is a xar archive: a header, a zlib-compressed XML table of contents, then the files.
A product package holds a Distribution file (XML, with JavaScript that the Installer runs) and a
folder per component package. A component package (or a whole "flat component" .pkg) holds
PackageInfo, Bom, Payload (the files it installs) and Scripts (preinstall, postinstall and their
helpers, which run as root). Payload and Scripts are cpio archives compressed with gzip, or with
Apple's pbzx (a chain of xz chunks).

Payload and Scripts are unpacked here too, so their files are members of the package itself,
named the way the package lays them out (Tool.pkg/Scripts/postinstall,
Tool.pkg/Payload/Applications/Tool.app/Contents/MacOS/Tool). Everything happens in memory;
nothing is written to disk and nothing is run.
"""
from __future__ import annotations

import base64
import bz2
import gzip
import io
import lzma
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import Iterator
from xml.parsers import expat

from . import cpio, links, xmltags
from .analysis import Finding
from .archives import Budget, Member, Stream, Work, gib, too_much_work
from .search import behind

MAX_TOC = 16 << 20           # bytes of table of contents, uncompressed
MAX_NODES = 1_000_000        # XML elements in it that say something here
MAX_NAME, MAX_PATH = 1000, 4000     # characters kept of the name of a file, and of its path: a Mac allows 255 and 1,023
MAX_PARTS = 1000             # files of a package that say what it does
CUT = "only the beginning of its table of contents was read"
PBZX = b"pbzx"


class XarError(Exception):
    """The table of contents could not be read."""


@dataclass(slots=True)
class Entry:
    name: str                # can also be a path
    kind: str                # "file", "directory", "symlink", ...
    folder: Entry | None = None
    offset: int = -1         # in the heap; -1: no data
    length: int = 0          # stored bytes
    size: int = 0            # bytes once decoded
    encoding: str = ""
    target: str = ""         # of a symlink

    @property
    def base(self) -> str:
        return self.name.rpartition("/")[2]

    @property
    def path(self) -> str:
        """The end of it, if it is very long. It is only put together when asked for: a hundred thousand files can be in
        the same folder with a long name."""
        entry, parts, left = self, [], MAX_PATH
        while entry is not None and left > 0:
            parts.append(entry.name)
            left -= len(entry.name) + 1
            entry = entry.folder
        return "/".join(filter(None, reversed(parts)))[-MAX_PATH:]


@dataclass
class Toc:
    entries: list
    heap: int                                       # file offset where the heap starts
    certificates: list = field(default_factory=list)  # DER bytes, signing certificate first
    note: str = ""                                  # why some of it was not read


# ---------------------------------------------------------------- the XML in it

_TAGS = {"xar", "toc", "file", "name", "type", "link", "data", "offset", "length", "size", "encoding", "signature",
         "x-signature", "KeyInfo", "X509Data", "X509Certificate"}


class _Node:
    __slots__ = ("tag", "attrs", "children", "text")

    def __init__(self, tag: str, attrs: dict | None):
        self.tag, self.attrs, self.children, self.text = tag, attrs, (), ""     # most have nothing in them

    def add(self, node: _Node) -> None:
        if self.children:
            self.children.append(node)
        else:
            self.children = [node]

    def find(self, tag: str):
        return next((c for c in self.children if c.tag == tag), None)

    def value(self, tag: str) -> str:
        node = self.find(tag)
        return node.text.strip() if node is not None else ""


class _Enough(Exception):
    pass


def _parse_xml(raw: bytes) -> tuple[_Node, str]:
    """A tree of the elements that matter here, without what is in others, and what is wrong with the rest."""
    parser = expat.ParserCreate()
    parser.buffer_text = True           # fewer calls for a text of many lines and references
    root = _Node("", None)
    stack, count, passed = [(root, [])], 0, 0       # the open elements, each with the pieces of its text

    def start(tag, attrs):
        nonlocal count, passed
        name = tag.rpartition(":")[2]
        if passed or name not in _TAGS:
            passed += 1
            return
        count += 1
        if count > MAX_NODES:
            raise _Enough
        node = _Node(name, attrs or None)
        stack[-1][0].add(node)
        stack.append((node, []))

    def end(_tag):
        nonlocal passed
        if passed:
            passed -= 1
            return
        node, pieces = stack.pop()
        node.text = "".join(pieces)

    def text(data):
        if not passed:
            stack[-1][1].append(data)

    parser.StartElementHandler, parser.EndElementHandler, parser.CharacterDataHandler = start, end, text
    # With this one, what the document declares to stand for other text is left out, as the Mac's reader does it.
    parser.DefaultHandler = lambda _data: None
    trouble = ""
    try:
        parser.Parse(raw[:MAX_TOC], len(raw) <= MAX_TOC)
    except _Enough:
        trouble = CUT
    except expat.ExpatError as e:
        trouble = f"its table of contents is damaged ({e})"
        if not root.children:
            raise XarError(f"table of contents is not valid XML ({e})") from None
    if not root.children:
        raise XarError("empty table of contents")
    return root.children[0], trouble or CUT * (len(raw) > MAX_TOC)


# ---------------------------------------------------------------- xar

def is_xar(data: bytes) -> bool:
    return data[:4] == b"xar!" and len(data) >= 28


def read_toc(data: bytes) -> Toc:
    if not is_xar(data):
        raise XarError("not a xar archive")
    hsize, _version, clen, _ulen, _alg = struct.unpack_from(">HHQQI", data, 4)
    if hsize < 28 or hsize + clen > len(data):
        raise XarError("the table of contents lies outside the file")
    d = zlib.decompressobj()
    try:
        raw = d.decompress(data[hsize:hsize + clen], MAX_TOC + 1)
    except zlib.error as e:
        raise XarError(f"table of contents does not decompress ({e})") from None
    root, note = _parse_xml(raw)
    toc = root.find("toc")
    if root.tag != "xar" or toc is None:
        raise XarError("no table of contents")
    out = Toc(entries=[], heap=hsize + clen, note=note)
    for sig in ("signature", "x-signature"):
        node = toc.find(sig)
        if node is None:
            continue
        for cert in _walk(node):
            if cert.tag == "X509Certificate":
                try:
                    out.certificates.append(base64.b64decode("".join(cert.text.split()), validate=True))
                except (ValueError, TypeError):
                    pass
        if out.certificates:
            break
    _files(toc, out.entries)
    return out


def _walk(node: _Node):
    """An element and all that are in it, in the order of the document."""
    todo = [node]
    while todo:
        node = todo.pop()
        yield node
        todo += reversed(node.children)


def _files(toc: _Node, out: list) -> None:
    todo: list[tuple[_Node, Entry | None]] = [(f, None) for f in reversed(toc.children) if f.tag == "file"]
    while todo:
        f, folder = todo.pop()
        if not f.children:
            continue
        name = f.value("name").replace("\\", "/").strip("/")
        e = Entry(name=name[-MAX_NAME:], kind=f.value("type") or "file", folder=folder)
        if e.kind == "symlink":
            e.target = f.value("link")
        data = f.find("data")
        if data is not None:
            try:
                e.offset = int(data.value("offset") or -1)
                e.length = int(data.value("length") or 0)
                e.size = int(data.value("size") or 0)
            except ValueError:
                e.offset = -1
            enc = data.find("encoding")
            e.encoding = enc.attrs.get("style", "") if enc is not None and enc.attrs else ""
        out.append(e)
        todo += [(inner, e) for inner in reversed(f.children) if inner.tag == "file"]


def _decoder(encoding: str):
    """A function that decodes up to `limit` bytes of a xar member's data."""
    enc = encoding.lower()
    if "gzip" in enc or "zlib" in enc:
        def decode(raw: bytes, limit: int, work: Work) -> bytes:
            # "application/x-gzip" in xar is a zlib stream; accept real gzip and raw deflate too.
            for wbits in (15, 31, -15):
                try:
                    return Stream(zlib.decompressobj(wbits), raw, work).read(limit + 1)
                except zlib.error:
                    continue
            raise ValueError("not zlib, gzip or deflate data")
        return decode
    if "bzip2" in enc:
        return lambda raw, limit, work: Stream(bz2.BZ2Decompressor(), raw, work).read(limit + 1)
    if "lzma" in enc or "xz" in enc:
        return lambda raw, limit, work: Stream(lzma.LZMADecompressor(), raw, work).read(limit + 1)
    if enc in ("", "application/octet-stream"):
        return lambda raw, limit, work: raw
    return None


def members(data: bytes, budget: Budget) -> Iterator[Member]:
    try:
        toc = read_toc(data)
    except (XarError, struct.error) as e:
        yield Member("", note=f"unreadable xar archive: {e}")
        return
    lim, work = budget.limits, Work(budget.limits.max_work_bytes)
    # 7-Zip makes a file of whatever has contents, but for a folder, and so also of a link that has some.
    files = [e for e in toc.entries if e.kind != "directory" and (e.offset >= 0 or e.target or e.kind == "file" and e.name)]
    if toc.note:
        yield Member("", note=toc.note)
    if len(files) > lim.max_members:
        yield Member("", note=f"only the first {lim.max_members} of {len(files)} files scanned")
        files = files[:lim.max_members]
    for e in files:
        path = e.path
        if e.target:
            yield Member(path, link=links.Link(path, e.target))
        if e.offset < 0:
            if not e.target:
                yield Member(path, b"")
            continue
        start = toc.heap + e.offset
        if start + e.length > len(data):
            yield Member(path, note="its data lies past the end of the file")
            continue
        if e.size >= lim.bomb_bytes and e.size / max(e.length, 1) > lim.max_ratio:
            yield Member(path, bomb=3, note=f"expands to {gib(e.size)}, not unpacked")
            continue
        decode = _decoder(e.encoding)
        if decode is None:
            yield Member(path, note=f"stored with an unknown method ({e.encoding}), not unpacked")
            continue
        if not work.spend(e.length):        # they can all have the same data
            yield Member("", note=too_much_work(lim))
            return
        raw = data[start:start + e.length]
        unpack = e.base in ("Payload", "Scripts")
        if unpack and e.encoding.lower() in ("", "application/octet-stream") and _stream(raw) is not None:
            # Stored as it is (the usual case): its files are read straight from the stream, each
            # within the limits, however large the Payload is.
            yield from cpio_members(raw, path, budget, work)
            continue
        cap = min(lim.max_member_bytes, lim.max_total_bytes - budget.used)
        try:
            body = decode(raw, cap, work)
        except (ValueError, EOFError, OSError, lzma.LZMAError, zlib.error) as err:
            yield Member(path, note=f"unreadable: {err}")
            continue
        if work.over:
            yield Member("", note=too_much_work(lim))
            return
        if len(body) > cap:
            yield Member(path, note=f"larger than {_size(cap)} or the archive size budget, skipped")
            continue
        if unpack and _stream(body) is not None:
            yield from cpio_members(body, path, budget, work)
            continue
        budget.take(len(body))
        yield Member(path, data=body)


def _size(n: int) -> str:
    return f"{n >> 20} MiB" if n >= 1 << 20 else f"{n} bytes"


# ---------------------------------------------------------------- Payload and Scripts: cpio

class _Pbzx(io.RawIOBase):
    """Apple's pbzx stream: a header, then chunks that are each xz-compressed (or stored), each
    saying whether another follows. Chunks hold 16 MiB at most once decompressed."""

    def __init__(self, raw: bytes):
        self._raw, self._at, self._buf, self._pos, self._more = raw, 12, b"", 0, True
        if raw[:4] != PBZX or len(raw) < 12:
            raise ValueError("not a pbzx stream")

    def readable(self):
        return True

    def read(self, n: int = -1) -> bytes:
        have = len(self._buf) - self._pos
        parts = [self._buf[self._pos:]] if self._more and (n < 0 or have < n) else []
        while self._more and (n < 0 or have < n):
            if self._at + 16 > len(self._raw):
                self._more = False
                break
            flags, length = struct.unpack_from(">QQ", self._raw, self._at)
            chunk = self._raw[self._at + 16:self._at + 16 + length]
            self._at += 16 + length
            if len(chunk) < length:
                raise ValueError("pbzx chunk runs past the end")
            if chunk[:6] == b"\xfd7zXZ\x00":
                chunk = lzma.LZMADecompressor(format=lzma.FORMAT_XZ).decompress(chunk, 1 << 24)
            parts.append(chunk)
            have += len(chunk)
            self._more = bool(flags & (1 << 24))
        if parts:
            self._buf, self._pos = b"".join(parts), 0
        if n < 0:
            n = len(self._buf) - self._pos
        out = self._buf[self._pos:self._pos + n]
        self._pos += len(out)
        return out


def _stream(body: bytes):
    """A file-like reader of the cpio archive in Payload or Scripts, or None if it isn't one."""
    head = body[:6]
    if cpio.starts(body):
        return io.BytesIO(body)
    if head[:3] == b"\x1f\x8b\x08":
        return gzip.GzipFile(fileobj=io.BytesIO(body))
    if head[:4] == PBZX:
        return _Pbzx(body)
    if head == b"\xfd7zXZ\x00":
        return lzma.LZMAFile(io.BytesIO(body))
    if head[:3] == b"BZh":
        return bz2.BZ2File(io.BytesIO(body))
    return None


def cpio_members(body: bytes, prefix: str, budget: Budget, work: Work | None = None) -> Iterator[Member]:
    """The files and links in a (possibly compressed) cpio archive, named prefix/path. `work` is what may be done for
    this one and others."""
    if _stream(body) is None:
        yield Member(prefix, note="not a cpio archive, not unpacked")
    else:
        yield from cpio.members(lambda: _stream(body), prefix, budget, work)


# ---------------------------------------------------------------- warning signs

# Distribution JavaScript: system.run() starts a program while the Installer checks whether the
# package can be installed, as soon as it is opened (Silver Sparrow, 2021). Ordinary packages use
# the JavaScript only to compare versions and disk space.
_SYSTEM_RUN = re.compile(rb"system\s*\.\s*run(?:Once)?\s*\(([^)]{0,300})", re.S)
_SHELL_WORK = re.compile(rb"/bin/(?:ba|z)?sh|curl|wget|osascript|python|perl|base64|launchctl", re.I)
_SCRIPT_TAGS = "preinstall|postinstall|preflight|postflight"
# An install script that fetches code and runs it, or runs commands it carries encoded.
_FETCH = re.compile(rb"\b(?:curl|wget)\b")
_TO_SHELL = re.compile(rb"\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/(?:env\s+)?)?(?:ba|z)?sh\b")
_TO_FILE = re.compile(rb"\s-o|\s--output[=\s]|\s-O\b|>")
_MAKE_RUNNABLE = re.compile(rb"\bchmod\s+(?:-[a-z]+\s+){0,9}(?:[ugoa]*\+[rw]*x|[0-7]*[1357][0-7]{0,2})\b", re.I)
_DECODE = re.compile(rb"\bbase64\s+(?:-d|-D|--decode)\b")
_ENCODED = re.compile(rb"\becho\s+[\"']?[A-Za-z0-9+/=]{40,}[\"']?\s*\|\s*base64\s+(?:-d|-D|--decode)")


def package_findings(data: bytes) -> list[Finding]:
    """What the package as a whole does: who signed it, the scripts it runs, and Installer
    JavaScript that starts programs. Its files get their own checks as members."""
    try:
        toc = read_toc(data)
    except (XarError, struct.error):
        return []
    parts = [e for e in toc.entries if e.kind == "file" and e.base in ("PackageInfo", "Distribution", "Payload", "Scripts")]
    if all(e.base == "Scripts" for e in parts):
        return []        # a xar archive, but not an installer package
    # All of them can have the same data, which are read once then.
    budget, reader = Budget(_small_limits()), _Reader(data, toc)
    texts, scripts = {}, {}
    for e in parts[:MAX_PARTS]:
        if e.base != "Payload" and (raw := reader.read(e)) is not None:
            if e.base != "Scripts":
                texts[e.path] = raw
                continue
            for m in cpio_members(raw, e.path, budget, reader.work):
                if m.data is not None:
                    scripts[m.name] = m.data
    out = []
    signer = _cert_name(toc.certificates)
    detail = f"signed by {signer} (certificate not checked)" if signer else \
        ("signed (certificate not checked)" if toc.certificates else "not signed")
    # The scripts PackageInfo names, and those the Installer runs by their name alone.
    entry_points = {tag for name, t in texts.items() if name.endswith("PackageInfo")
                    for tag, attributes, _ in xmltags.walk(xmltags.decode(t), _SCRIPT_TAGS, "file") if attributes.get("file")}
    entry_points |= {n.rsplit("/", 1)[-1] for n in scripts if n.endswith(("Scripts/preinstall", "Scripts/postinstall"))}
    entry_points = sorted(entry_points)
    if entry_points:
        detail += "; runs scripts as root while installing: " + ", ".join(entry_points)
    payload = sum(e.base == "Payload" for e in parts)
    out.append(Finding("macpkg", "Mac installer package", 1,
                       detail + (f"; {payload} component package(s)" if payload > 1 else "")))
    for name, text in texts.items():
        if not name.endswith("Distribution"):
            continue
        calls = _SYSTEM_RUN.findall(text)
        if calls:
            strong = any(_SHELL_WORK.search(c) for c in calls)
            shown = calls[0].decode("utf-8", "replace").strip()[:120]
            out.append(Finding("macpkg", "Installer JavaScript runs programs when the package is opened", 4 if strong else 3,
                               f"system.run({shown}...); this happens before you agree to install"))
    for name, text in scripts.items():
        short = name.rsplit("/", 1)[-1]
        if behind(_FETCH, b"\n|;", _TO_SHELL, text) or (
                _MAKE_RUNNABLE.search(text) and behind(_FETCH, b"\n|;", _TO_FILE, text)):
            out.append(Finding("macpkg", "Install script downloads and runs code as root", 3, short))
            break
    for name, text in scripts.items():
        if _ENCODED.search(text) or behind(_DECODE, b"\n", _TO_SHELL, text):
            out.append(Finding("macpkg", "Install script runs commands it carries encoded", 3,
                               name.rsplit("/", 1)[-1]))
            break
    return out


def _small_limits():
    from .archives import Limits
    return Limits(max_members=1000, max_member_bytes=4 << 20, max_total_bytes=32 << 20, max_work_bytes=64 << 20)


class _Reader:
    """Reads files of a package, but the same data only once, and as long as there is work left."""

    def __init__(self, data: bytes, toc: Toc):
        self.data, self.heap, self.work = data, toc.heap, Work(_small_limits().max_work_bytes)
        self.seen: set[tuple[int, int, str]] = set()

    def read(self, e: Entry, limit: int = 8 << 20) -> bytes | None:
        start, decode, what = self.heap + e.offset, _decoder(e.encoding), (e.offset, e.length, e.encoding)
        if e.offset < 0 or start + e.length > len(self.data) or decode is None or what in self.seen:
            return None
        self.seen.add(what)
        if not self.work.spend(e.length):
            return None
        try:
            body = decode(self.data[start:start + e.length], limit, self.work)
        except (ValueError, EOFError, OSError, lzma.LZMAError, zlib.error):
            return None
        return body if len(body) <= limit and not self.work.over else None


_CN = re.compile(rb"\x06\x03\x55\x04\x03[\x0c\x13\x14\x16]([\x01-\x7f])")


def _cert_name(certs: list) -> str:
    """The subject name of the signing certificate: the first one that is not an authority."""
    for der in certs:
        names = [der[m.end():m.end() + m.group(1)[0]].decode("utf-8", "replace") for m in _CN.finditer(der)]
        # A certificate holds its issuer's name first, then its own.
        if names and "Certification Authority" not in names[-1] and "Root CA" not in names[-1]:
            return names[-1]
    return ""
