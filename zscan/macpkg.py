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

from .analysis import Finding
from .archives import Budget, Member, gib

MAX_TOC = 16 << 20           # bytes of table of contents, uncompressed
MAX_NODES = 2_000_000        # XML elements in it
CPIO_ODC, CPIO_NEWC = b"070707", (b"070701", b"070702")
PBZX = b"pbzx"
_CHUNK = 1 << 20


class XarError(Exception):
    """The table of contents could not be read."""


@dataclass
class Entry:
    path: str
    kind: str                # "file", "directory", "symlink", ...
    offset: int = -1         # in the heap; -1: no data
    length: int = 0          # stored bytes
    size: int = 0            # bytes once decoded
    encoding: str = ""


@dataclass
class Toc:
    entries: list
    heap: int                                       # file offset where the heap starts
    certificates: list = field(default_factory=list)  # DER bytes, signing certificate first


# ---------------------------------------------------------------- XML without a DTD

class _Node:
    __slots__ = ("tag", "attrs", "children", "text")

    def __init__(self, tag: str, attrs: dict):
        self.tag, self.attrs, self.children, self.text = tag, attrs, [], ""

    def find(self, tag: str):
        return next((c for c in self.children if c.tag == tag), None)

    def value(self, tag: str) -> str:
        node = self.find(tag)
        return node.text.strip() if node is not None else ""


def _parse_xml(raw: bytes) -> _Node:
    """A small element tree. Documents with a DTD are refused: a table of contents never has one,
    and that keeps entity tricks (billion laughs, external entities) out."""
    parser = expat.ParserCreate()
    root = _Node("", {})
    stack, count = [root], [0]

    def start(tag, attrs):
        count[0] += 1
        if count[0] > MAX_NODES:
            raise XarError("table of contents too large")
        node = _Node(tag, attrs)
        stack[-1].children.append(node)
        stack.append(node)

    def end(_tag):
        stack.pop()

    def text(data):
        stack[-1].text += data

    def refuse(*_args):
        raise XarError("table of contents declares a DTD")

    parser.StartElementHandler, parser.EndElementHandler, parser.CharacterDataHandler = start, end, text
    parser.StartDoctypeDeclHandler = parser.EntityDeclHandler = refuse
    try:
        parser.Parse(raw, True)
    except expat.ExpatError as e:
        raise XarError(f"table of contents is not valid XML ({e})") from None
    if not root.children:
        raise XarError("empty table of contents")
    return root.children[0]


# ---------------------------------------------------------------- xar

def is_xar(data: bytes) -> bool:
    return data[:4] == b"xar!" and len(data) >= 28


def read_toc(data: bytes) -> Toc:
    if not is_xar(data):
        raise XarError("not a xar archive")
    hsize, _version, clen, ulen, _alg = struct.unpack_from(">HHQQI", data, 4)
    if hsize < 28 or hsize + clen > len(data):
        raise XarError("the table of contents lies outside the file")
    if ulen > MAX_TOC:
        raise XarError(f"table of contents claims {ulen} bytes")
    d = zlib.decompressobj()
    try:
        raw = d.decompress(data[hsize:hsize + clen], MAX_TOC + 1)
    except zlib.error as e:
        raise XarError(f"table of contents does not decompress ({e})") from None
    if len(raw) > MAX_TOC:
        raise XarError("table of contents too large")
    root = _parse_xml(raw)
    toc = root.find("toc")
    if root.tag != "xar" or toc is None:
        raise XarError("no table of contents")
    out = Toc(entries=[], heap=hsize + clen)
    for sig in ("signature", "x-signature"):
        node = toc.find(sig)
        if node is None:
            continue
        for cert in _walk(node):
            if cert.tag.endswith("X509Certificate"):
                try:
                    out.certificates.append(base64.b64decode("".join(cert.text.split()), validate=True))
                except (ValueError, TypeError):
                    pass
        if out.certificates:
            break
    _files(toc, "", out.entries, 0)
    return out


def _walk(node: _Node):
    yield node
    for c in node.children:
        yield from _walk(c)


def _files(node: _Node, prefix: str, out: list, depth: int) -> None:
    if depth > 64:
        return
    for f in node.children:
        if f.tag != "file":
            continue
        name = f.value("name").replace("\\", "/").strip("/")
        path = f"{prefix}/{name}" if prefix else name
        e = Entry(path=path, kind=f.value("type") or "file")
        data = f.find("data")
        if data is not None:
            try:
                e.offset = int(data.value("offset") or -1)
                e.length = int(data.value("length") or 0)
                e.size = int(data.value("size") or 0)
            except ValueError:
                e.offset = -1
            enc = data.find("encoding")
            e.encoding = enc.attrs.get("style", "") if enc is not None else ""
        out.append(e)
        _files(f, path, out, depth + 1)


def _decoder(encoding: str):
    """A function that decodes up to `limit` bytes of a xar member's data."""
    enc = encoding.lower()
    if "gzip" in enc or "zlib" in enc:
        def decode(raw: bytes, limit: int) -> bytes:
            # "application/x-gzip" in xar is a zlib stream; accept real gzip and raw deflate too.
            for wbits in (15, 31, -15):
                try:
                    return zlib.decompressobj(wbits).decompress(raw, limit + 1)
                except zlib.error:
                    continue
            raise ValueError("not zlib, gzip or deflate data")
        return decode
    if "bzip2" in enc:
        return lambda raw, limit: bz2.BZ2Decompressor().decompress(raw, limit + 1)
    if "lzma" in enc or "xz" in enc:
        return lambda raw, limit: lzma.LZMADecompressor().decompress(raw, limit + 1)
    if enc in ("", "application/octet-stream"):
        return lambda raw, limit: raw
    return None


def members(data: bytes, budget: Budget) -> Iterator[Member]:
    try:
        toc = read_toc(data)
    except (XarError, struct.error) as e:
        yield Member("", note=f"unreadable xar archive: {e}")
        return
    lim = budget.limits
    files = [e for e in toc.entries if e.kind == "file"]
    if len(files) > lim.max_members:
        yield Member("", note=f"only the first {lim.max_members} of {len(files)} files scanned")
        files = files[:lim.max_members]
    for e in files:
        if e.offset < 0:
            yield Member(e.path, data=b"")       # an empty file
            continue
        start = toc.heap + e.offset
        if start + e.length > len(data):
            yield Member(e.path, note="its data lies past the end of the file")
            continue
        if e.size >= lim.bomb_bytes and e.size / max(e.length, 1) > lim.max_ratio:
            yield Member(e.path, bomb=3, note=f"expands to {gib(e.size)}, not unpacked")
            continue
        decode = _decoder(e.encoding)
        if decode is None:
            yield Member(e.path, note=f"stored with an unknown method ({e.encoding}), not unpacked")
            continue
        raw = data[start:start + e.length]
        unpack = e.path.rsplit("/", 1)[-1] in ("Payload", "Scripts")
        if unpack and e.encoding.lower() in ("", "application/octet-stream") and _stream(raw) is not None:
            # Stored as it is (the usual case): its files are read straight from the stream, each
            # within the limits, however large the Payload is.
            yield from cpio_members(raw, e.path, budget)
            continue
        cap = min(lim.max_member_bytes, lim.max_total_bytes - budget.used)
        try:
            body = decode(raw, cap)
        except (ValueError, EOFError, OSError, lzma.LZMAError, zlib.error) as err:
            yield Member(e.path, note=f"unreadable: {err}")
            continue
        if len(body) > cap:
            yield Member(e.path, note=f"larger than {_size(cap)} or the archive size budget, skipped")
            continue
        if unpack and _stream(body) is not None:
            yield from cpio_members(body, e.path, budget)
            continue
        budget.take(len(body))
        yield Member(e.path, data=body)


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
        while self._more and (n < 0 or len(self._buf) - self._pos < n):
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
            self._buf, self._pos = self._buf[self._pos:] + chunk, 0
            self._more = bool(flags & (1 << 24))
        if n < 0:
            n = len(self._buf) - self._pos
        out = self._buf[self._pos:self._pos + n]
        self._pos += len(out)
        return out


def _stream(body: bytes):
    """A file-like reader of the cpio archive in Payload or Scripts, or None if it isn't one."""
    head = body[:6]
    if head == CPIO_ODC or head in CPIO_NEWC:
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


def is_cpio(data: bytes) -> bool:
    return data[:6] == CPIO_ODC or data[:6] in CPIO_NEWC


def cpio_members(body: bytes, prefix: str, budget: Budget) -> Iterator[Member]:
    """The regular files of a (possibly compressed) cpio archive, named prefix/path."""
    lim = budget.limits
    stream = _stream(body)
    if stream is None:
        yield Member(prefix, note="not a cpio archive, not unpacked")
        return
    work, count = 0, 0
    label = prefix + "/" if prefix else ""
    try:
        with stream:
            while True:
                magic = _read(stream, 6)
                if not magic:
                    break
                if magic == CPIO_ODC:
                    head = _read(stream, 70)
                    mode, namesize, size = int(head[12:18], 8), int(head[53:59], 8), int(head[59:70], 8)
                    pad = 0
                elif magic in CPIO_NEWC:
                    head = _read(stream, 104)
                    mode, size, namesize = int(head[8:16], 16), int(head[48:56], 16), int(head[88:96], 16)
                    pad = 4
                else:
                    yield Member(label, note="damaged cpio header, the rest is not unpacked")
                    return
                if namesize > 4096:
                    yield Member(label, note="damaged cpio header, the rest is not unpacked")
                    return
                name = _read(stream, namesize).rstrip(b"\0").decode("utf-8", "replace")
                if pad:
                    _read(stream, -(6 + 104 + namesize) % 4)
                if name == "TRAILER!!!":
                    break
                path = name[2:] if name.startswith("./") else name.lstrip("/")
                regular = mode & 0o170000 == 0o100000
                count += 1
                if regular and count > lim.max_members:
                    yield Member("", note=f"only the first {lim.max_members} files of {prefix} scanned")
                    return
                work += size + namesize + 110      # header bytes count too: a stream of empty entries is work
                if work > lim.max_work_bytes:
                    yield Member("", note=f"{prefix}: stopped after unpacking {gib(work)}; the rest is not scanned")
                    return
                if regular and path and size <= lim.max_member_bytes and budget.take(size):
                    blob = _read(stream, size)
                    if len(blob) < size:
                        yield Member(label + path, note="cut off")
                        return
                    yield Member(label + path, data=blob)
                else:
                    _skip(stream, size)
                    if regular and path:
                        yield Member(label + path, note="too large or archive size budget used up, skipped")
                if pad:
                    _skip(stream, -size % 4)
    except (ValueError, EOFError, OSError, lzma.LZMAError, zlib.error) as e:
        yield Member("", note=f"{prefix or 'cpio'}: unreadable from here on ({type(e).__name__}: {e})")


def _read(stream, n: int) -> bytes:
    parts, got = [], 0
    while got < n:
        b = stream.read(min(n - got, _CHUNK))
        if not b:
            break
        parts.append(b)
        got += len(b)
    return b"".join(parts)


def _skip(stream, n: int) -> None:
    while n > 0:
        b = stream.read(min(n, _CHUNK))
        if not b:
            return
        n -= len(b)


# ---------------------------------------------------------------- warning signs

# Distribution JavaScript: system.run() starts a program while the Installer checks whether the
# package can be installed, as soon as it is opened (Silver Sparrow, 2021). Ordinary packages use
# the JavaScript only to compare versions and disk space.
_SYSTEM_RUN = re.compile(rb"system\s*\.\s*run(?:Once)?\s*\(([^)]{0,300})", re.S)
_SHELL_WORK = re.compile(rb"/bin/(?:ba|z)?sh|curl|wget|osascript|python|perl|base64|launchctl", re.I)
_SCRIPT_NAMES = re.compile(rb"<(preinstall|postinstall|preflight|postflight)\b[^>]*\bfile\s*=\s*[\"']([^\"']+)")
# An install script that fetches code and runs it, or runs commands it carries encoded.
_PIPE_TO_SHELL = re.compile(rb"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/(?:env\s+)?)?(?:ba|z)?sh\b")
_FETCH_TO_FILE = re.compile(rb"\b(?:curl|wget)\b[^\n;|]*?(?:\s-o\s*|\s--output[=\s]|\s-O\b|>\s*)")
_MAKE_RUNNABLE = re.compile(rb"\bchmod\s+(?:-[a-z]+\s+)*(?:[ugoa]*\+[rw]*x|[0-7]?[0-7]*[1357][0-7]{0,2})\b", re.I)
_ENCODED = re.compile(rb"\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:/bin/)?(?:ba|z)?sh\b|"
                      rb"\becho\s+[\"']?[A-Za-z0-9+/=]{40,}[\"']?\s*\|\s*base64\s+(?:-d|-D|--decode)")


def package_findings(data: bytes) -> list[Finding]:
    """What the package as a whole does: who signed it, the scripts it runs, and Installer
    JavaScript that starts programs. Its files get their own checks as members."""
    try:
        toc = read_toc(data)
    except (XarError, struct.error):
        return []
    files = {e.path: e for e in toc.entries if e.kind == "file"}
    if not any(p.rsplit("/", 1)[-1] in ("PackageInfo", "Distribution", "Payload") for p in files):
        return []        # a xar archive, but not an installer package
    budget = Budget(_small_limits())
    texts = {}
    for name in [p for p in files if p.rsplit("/", 1)[-1] in ("Distribution", "PackageInfo")]:
        m = _read_member(data, toc, files[name])
        if m is not None:
            texts[name] = m
    scripts = {}
    for path, e in files.items():
        if path.rsplit("/", 1)[-1] == "Scripts":
            raw = _read_member(data, toc, e)
            if raw is not None:
                for m in cpio_members(raw, path, budget):
                    if m.data is not None:
                        scripts[m.name] = m.data
    out = []
    signer = _cert_name(toc.certificates)
    detail = f"signed by {signer} (certificate not checked)" if signer else \
        ("signed (certificate not checked)" if toc.certificates else "not signed")
    # The scripts PackageInfo names, and those the Installer runs by their name alone.
    entry_points = {n.decode() for name, t in texts.items() if name.endswith("PackageInfo")
                    for n, _ in _SCRIPT_NAMES.findall(t)}
    entry_points |= {n.rsplit("/", 1)[-1] for n in scripts if n.endswith(("Scripts/preinstall", "Scripts/postinstall"))}
    entry_points = sorted(entry_points)
    if entry_points:
        detail += "; runs scripts as root while installing: " + ", ".join(entry_points)
    payload = sum(1 for p in files if p.rsplit("/", 1)[-1] == "Payload")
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
        if _PIPE_TO_SHELL.search(text) or (_FETCH_TO_FILE.search(text) and _MAKE_RUNNABLE.search(text)):
            out.append(Finding("macpkg", "Install script downloads and runs code as root", 3, short))
            break
    for name, text in scripts.items():
        if _ENCODED.search(text):
            out.append(Finding("macpkg", "Install script runs commands it carries encoded", 3,
                               name.rsplit("/", 1)[-1]))
            break
    return out


def _small_limits():
    from .archives import Limits
    return Limits(max_members=1000, max_member_bytes=4 << 20, max_total_bytes=32 << 20, max_work_bytes=64 << 20)


def _read_member(data: bytes, toc: Toc, e: Entry, limit: int = 8 << 20) -> bytes | None:
    start = toc.heap + e.offset
    if e.offset < 0 or start + e.length > len(data):
        return None
    decode = _decoder(e.encoding)
    if decode is None:
        return None
    try:
        body = decode(data[start:start + e.length], limit)
    except (ValueError, EOFError, OSError, lzma.LZMAError, zlib.error):
        return None
    return body if len(body) <= limit else None


_CN = re.compile(rb"\x06\x03\x55\x04\x03[\x0c\x13\x14\x16]([\x01-\x7f])")


def _cert_name(certs: list) -> str:
    """The subject name of the signing certificate: the first one that is not an authority."""
    for der in certs:
        names = [der[m.end():m.end() + m.group(1)[0]].decode("utf-8", "replace") for m in _CN.finditer(der)]
        # A certificate holds its issuer's name first, then its own.
        if names and "Certification Authority" not in names[-1] and "Root CA" not in names[-1]:
            return names[-1]
    return ""
