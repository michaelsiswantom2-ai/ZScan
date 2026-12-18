"""Linked OLE objects: objects in a document that point at a file or a web address for their data.

A linked object keeps its source in the object's "\\x01Ole" stream (MS-OLEDS 2.3.3) as monikers
(MS-OSHARED 2.3.7), which Office binds to update the object, often as the document opens. That is
how exploit documents reach out:

- CVE-2017-0199: a URL moniker to a web address. The server answers with an HTML application,
  which Office hands to mshta.exe, and it runs.
- CVE-2017-8570: a composite moniker, a file moniker to a scriptlet (.sct) followed by a "new"
  moniker, which runs it.
- CVE-2017-8759: the SOAP moniker, which builds and runs code from a WSDL description it fetches.
- A link to a UNC path (\\\\server\\share) makes Windows send that computer the user's sign-in hash.

RTF also has OLE 1.0 links (MS-OLEDS 2.2.6), whose topic names the source. Nothing is fetched or
run here: the monikers are only read.
"""
from __future__ import annotations

import re
import struct
import uuid
from dataclasses import dataclass

URL_MONIKER = "79EAC9E0-BAF9-11CE-8C82-00AA004BA90B"
FILE_MONIKER = "00000303-0000-0000-C000-000000000046"
ITEM_MONIKER = "00000304-0000-0000-C000-000000000046"
ANTI_MONIKER = "00000305-0000-0000-C000-000000000046"
COMPOSITE_MONIKER = "00000309-0000-0000-C000-000000000046"
NEW_MONIKER = "ECABAFC6-7F19-11D2-978E-0000F8757E2A"
SOAP_MONIKER = "ECABB0C7-7F19-11D2-978E-0000F8757E2A"
SCRIPT_MONIKER = "06290BD3-48AA-11D2-8432-006008C3FBFC"
# Monikers that only take part in a link (a cell or bookmark in the source, a step up a path).
PARTS = {"00000306-0000-0000-C000-000000000046": "pointer", "00000308-0000-0000-C000-000000000046": "packager",
         "0000031A-0000-0000-C000-000000000046": "class"}
RUNS = {SOAP_MONIKER: "soap", NEW_MONIKER: "new", SCRIPT_MONIKER: "script"}

LINKED = "linked-object"
REMOTE = "Document fetches a remote object when opened"
EXPLOIT_STYLE = "Document opens an exploit-style link when loaded"
LINKED_RUNS = "Document object is linked to a file that runs code"
TOO_COMPLEX = "Document object has a link too complex to read"
# URL handlers that run what they are given: a link to one is an exploit, never a document's data.
EXPLOIT_SCHEMES = ("ms-msdt:", "search-ms:", "ms-officecmd:", "mhtml:", "script:", "javascript:", "vbscript:",
                   "ms-its:", "mk:")
REMOTE_SCHEMES = ("http:", "https:", "ftp:", "ms-word:", "ms-excel:", "ms-powerpoint:", "ms-appinstaller:")

MAX_MONIKERS = 64       # in one link, composites included: no real link needs more, and padding could hide one
MAX_TEXT = 300          # characters of a path or address that are shown


@dataclass
class Link:
    """One moniker of a link: kind is url, file, item, anti, soap, new, script, part, unknown, or
    too-many where reading stopped at MAX_MONIKERS."""
    kind: str
    target: str = ""
    clsid: str = ""


def guid(b: bytes) -> str:
    """A class ID as stored (the first three parts little-endian), in its usual written form."""
    d1, d2, d3 = struct.unpack_from("<IHH", b)
    return f"{d1:08X}-{d2:04X}-{d3:04X}-{b[8:10].hex().upper()}-{b[10:16].hex().upper()}"


def _clean(text: str) -> str:
    return "".join(c for c in text if c >= " " and c != "\x7f").strip()[:MAX_TEXT]


def _utf16z(b: bytes) -> str:
    """UTF-16 text up to its NUL."""
    return b[:len(b) // 2 * 2].decode("utf-16-le", "replace").split("\0", 1)[0]


def _first_text(b: bytes) -> str:
    """The first run of 4 or more printable characters (UTF-16 or ASCII) in a moniker's data: what
    is worth showing of one whose layout is not known."""
    b = b[:4096]
    wide = "".join(ch if " " <= ch < "\x7f" else "\0" for ch in b[:len(b) // 2 * 2].decode("utf-16-le", "replace"))
    runs = [r for r in wide.split("\0") if len(r) >= 4]
    if runs:
        return _clean(runs[0])
    narrow = "".join(chr(c) if 32 <= c < 127 else "\0" for c in b)
    runs = [r for r in narrow.split("\0") if len(r) >= 4]
    return _clean(runs[0]) if runs else ""


def _file_moniker(d: bytes, pos: int, end: int) -> tuple[Link, int]:
    """MS-OSHARED 2.3.7.8: the path in the ANSI code page, then (Windows adds it whenever it can)
    the same path in UTF-16, in the first of a list of extra blocks."""
    anti, n = struct.unpack_from("<HI", d, pos)
    pos += 6
    if n > 32767 or pos + n + 28 > end:
        raise ValueError("file moniker past the end")
    ansi = d[pos:pos + n].split(b"\0", 1)[0].decode("cp1252", "replace")
    pos += n + 24                       # endServer, versionNumber (0xDEAD), 20 reserved bytes
    size, = struct.unpack_from("<I", d, pos)
    pos += 4
    wide = ""
    if size:
        if size < 6 or size > end - pos:
            raise ValueError("file moniker past the end")
        nbytes, = struct.unpack_from("<I", d, pos)
        wide = _utf16z(d[pos + 6:pos + 6 + min(nbytes, size - 6)])
        pos += size
    return Link("file", "..\\" * min(anti, 64) + _clean(wide or ansi)), pos


def _moniker(d: bytes, pos: int, end: int, chain: list, read: list | None = None) -> int:
    """Read the moniker at pos (its class ID, then its data) into chain and return where it ends.
    Raises ValueError where the data can't be followed: after a moniker whose layout is not known,
    nothing more can be read. read counts the monikers so far, composites included."""
    read = [0] if read is None else read
    if pos + 16 > end:
        raise ValueError("moniker past the end")
    read[0] += 1
    if read[0] > MAX_MONIKERS:
        chain.append(Link("too-many"))
        raise ValueError("too many monikers")
    clsid = guid(d[pos:pos + 16])
    pos += 16
    if clsid == URL_MONIKER:            # its length, the URL in UTF-16, then perhaps 24 more bytes
        n, = struct.unpack_from("<I", d, pos)
        if n > end - pos - 4:
            raise ValueError("URL moniker past the end")
        chain.append(Link("url", _clean(_utf16z(d[pos + 4:pos + 4 + n])), clsid))
        return pos + 4 + n
    if clsid == FILE_MONIKER:
        link, pos = _file_moniker(d, pos, end)
        chain.append(link)
        return pos
    if clsid == COMPOSITE_MONIKER:      # how many, then each moniker in turn
        count, = struct.unpack_from("<I", d, pos)
        pos += 4
        for _ in range(count):          # ends with the data, or at MAX_MONIKERS
            pos = _moniker(d, pos, end, chain, read)
        return pos
    if clsid == ITEM_MONIKER:           # a delimiter, then the item: each a length and its text
        n, = struct.unpack_from("<I", d, pos)
        pos += 4 + n
        m, = struct.unpack_from("<I", d, pos)
        if pos + 4 + m > end:
            raise ValueError("item moniker past the end")
        chain.append(Link("item", _clean(d[pos + 4:pos + 4 + m].split(b"\0", 1)[0].decode("cp1252", "replace"))))
        return pos + 4 + m
    if clsid == ANTI_MONIKER:
        chain.append(Link("anti"))
        return pos + 4
    chain.append(Link(RUNS.get(clsid, "part" if clsid in PARTS else "unknown"), _first_text(d[pos:end]), clsid))
    raise ValueError("a moniker whose length is not known")


def ole_links(raw: bytes) -> list[list[Link]]:
    """The links in an object's \\x01Ole stream: the monikers of its relative source, then of its
    absolute source. An embedded (not linked) object's stream is 20 bytes and holds none."""
    out: list[list[Link]] = []
    if len(raw) <= 20:
        return out
    reserved, = struct.unpack_from("<I", raw, 16)          # each size counts its own 4 bytes
    pos = 16 + reserved if reserved >= 4 else 20
    for _ in range(2):
        if pos + 4 > len(raw):
            break
        size, = struct.unpack_from("<I", raw, pos)
        if size == 0:
            pos += 4
            continue
        if size < 20 or pos + size > len(raw):
            break
        chain: list[Link] = []
        try:
            _moniker(raw, pos + 4, pos + size, chain)
        except (ValueError, struct.error):
            pass
        if chain:
            out.append(chain)
        pos += size
    return out


_CARVED = [uuid.UUID(c).bytes_le for c in (URL_MONIKER, FILE_MONIKER, COMPOSITE_MONIKER, SOAP_MONIKER, NEW_MONIKER,
                                            SCRIPT_MONIKER)]


def carve(raw: bytes, limit: int = 32) -> list[list[Link]]:
    """Monikers found by their class IDs, for an object whose OLE file could not be opened."""
    out: list[list[Link]] = []
    for needle in _CARVED:
        at = raw.find(needle)
        while at >= 0 and len(out) < limit:
            chain: list[Link] = []
            try:
                _moniker(raw, at, len(raw), chain)
            except (ValueError, struct.error):
                pass
            if chain:
                out.append(chain)
            at = raw.find(needle, at + 16)
    return out


def ole1_link(raw: bytes) -> tuple[str, str] | None:
    """(class name, topic) of an OLE 1.0 linked object (MS-OLEDS 2.2.6): the topic is the file or
    address the link reads."""
    try:
        _version, fmt = struct.unpack_from("<II", raw, 0)
        if fmt != 1:
            return None
        pos, names = 8, []
        for _ in range(2):                  # class name, topic
            n, = struct.unpack_from("<I", raw, pos)
            if n > 32768 or pos + 4 + n > len(raw):
                return None
            names.append(_clean(raw[pos + 4:pos + 4 + n].split(b"\0", 1)[0].decode("cp1252", "replace")))
            pos += 4 + n
    except struct.error:
        return None
    return names[0], names[1]


# ---------------------------------------------------------------- what a link means

def _local(path: str) -> str:
    r"""A path without the \\?\ prefix of long paths, or "" for one on another computer."""
    p = path.strip()
    low = p.lower()
    if low.startswith(("\\\\?\\unc\\", "//?/unc/")):
        return ""
    if low.startswith(("\\\\?\\", "\\\\.\\", "//?/", "//./")):
        return p[4:]
    return "" if p.startswith(("\\\\", "//")) else p


def _file_url(url: str) -> str:
    """file:///C:/x as C:/x; file://server/x as \\\\server\\x."""
    rest = url[5:]
    if rest.startswith("//"):
        host, _, path = rest[2:].partition("/")
        if host and host.lower() != "localhost":
            return "\\\\" + host + "\\" + path.replace("/", "\\")
        rest = path
    return rest.lstrip("/") if len(rest) > 2 and rest.lstrip("/")[1:2] == ":" else rest


_SCHEME = re.compile(r"[a-z][a-z0-9+.-]+:")         # two letters at least: "C:" is a drive


def _rate_path(prefix: str, path: str) -> tuple[int, str, str]:
    from . import mail          # mail rates the files messages carry (and imports oleobjects)
    local = _local(path)
    if not local:
        return 4, REMOTE, (f"{prefix}{path}: an OLE link to another computer. Updating it loads the file "
                           "from there and sends that computer the Windows sign-in hash")
    _severity, what = mail.classify(local)
    if what in ("runs code when opened", "is a program or installer"):
        return 4, LINKED_RUNS, f"{prefix}{path}, which {what}"
    return 1, "Document object is linked to a file", f"{prefix}{path}"


def _rate(prefix: str, link: Link) -> tuple[int, str, str] | None:
    """A file moniker can hold an address and a URL moniker a path: what counts is the text."""
    target = link.target
    if link.kind not in ("file", "url") or not target:
        return None
    low = target.lower()
    if not _SCHEME.match(low):
        return _rate_path(prefix, target)
    if low.startswith(EXPLOIT_SCHEMES):
        return 5, EXPLOIT_STYLE, f"{prefix}{target}: an OLE link to a handler that runs code"
    if low.startswith("file:"):
        return _rate_path(prefix, _file_url(target))
    if low.startswith(REMOTE_SCHEMES):
        return 4, REMOTE, (f"{prefix}{target}: an OLE link, which Office follows to update the object "
                           "(how CVE-2017-0199 documents load code)")
    return 1, "Document object is linked to an address", f"{prefix}{target}"


def rate(where: str, chains: list[list[Link]]) -> list[tuple[int, str, str]]:
    """(severity, title, detail) for the links of one object. The absolute source is looked at
    first, as it names more; a title is given once."""
    out: list[tuple[int, str, str]] = []
    prefix = f"{where}: " if where else ""
    for chain in reversed(chains):
        kinds = {link.kind: link for link in chain}
        paths = [link.target for link in chain if link.kind in ("file", "url") and link.target]
        if "soap" in kinds:
            text = kinds["soap"].target
            out.append((5, "OLE link exploit (CVE-2017-8759)",
                        f"{prefix}a SOAP moniker{f' ({text})' if text else ''}: Office builds and runs code "
                        "from the description it fetches"))
        if "new" in kinds or "script" in kinds:
            what, cve = ("a new moniker", "CVE-2017-8570") if "new" in kinds else ("a script moniker", "CVE-2017-0199")
            if paths:
                detail = f"a link to {paths[0]} with {what}, which runs it as a scriptlet"
            else:
                detail = f"{what}, which runs a scriptlet"
            out.append((5, f"OLE link exploit ({cve})", prefix + detail))
        for link in chain:
            found = _rate(prefix, link)
            if found:
                out.append(found)
        if "unknown" in kinds:
            out.append((2, "Document object is linked in an unusual way",
                        f"{prefix}a moniker Office documents don't normally use ({kinds['unknown'].clsid})"))
        if "too-many" in kinds:
            out.append((3, TOO_COMPLEX, f"{prefix}a link of more than {MAX_MONIKERS} parts, which is never needed "
                                        "and can hide where the link leads"))
    seen: set = set()
    return [f for f in out if not (f[1] in seen or seen.add(f[1]))]
