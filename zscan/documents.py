"""Office documents: VBA macros, remote templates and exploit-shaped embedded objects.

Nothing is opened in Office and nothing runs. Three checks:

- VBA macros in OLE files (.doc, .xls, .ppt and the vbaProject.bin inside .docm/.xlsm) are
  extracted: the module source is stored compressed (MS-OVBA 2.4.1), so a plain byte scan sees
  almost nothing. The source of each module becomes an archive-like member (`doc!VBA/Module1`),
  so YARA rules and the suspicious-string checks read it, and the document gets a finding when
  a macro runs on opening and downloads, starts programs or calls Windows memory APIs.
- OOXML (.docx, .xlsx, .pptx and macro variants): relationships that point outside the file.
  A remote template or OLE object fetched on opening is how CVE-2017-0199 and Follina
  (CVE-2022-30190, `ms-msdt:`) documents work.
- RTF: embedded objects of the Equation Editor (CVE-2017-11882, CVE-2018-0802, still widely
  sent) and objects set to update themselves on opening.

Word fields that run commands through DDE are read in fields.py, Excel workbooks in excel.py.
"""
from __future__ import annotations

import functools
import posixpath
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

from . import cfb, excel, fields, xmltags, zips
from .analysis import Finding
from .excel import MACRO, PADDED

MAX_SOURCE = 4 << 20     # decompressed source per module
MAX_ALL_SOURCE = 32 << 20
MAX_MODULES = 500


# ---------------------------------------------------------------- MS-OVBA decompression

class CompressionError(ValueError):
    pass


def decompress(data: bytes, limit: int = MAX_SOURCE) -> bytes:
    """MS-OVBA 2.4.1 CompressedContainer -> bytes. Raises CompressionError on malformed input."""
    out, _end, trouble = _unpacked(data, 0, limit)
    if trouble:
        raise CompressionError(trouble)
    return out


def _unpacked(data: bytes, pos: int, limit: int) -> tuple[bytes, int, str]:
    """What is in the container that starts at a place, up to where it ends or is damaged; that place, and what is wrong."""
    out = bytearray()
    if data[pos:pos + 1] != b"\1":
        return b"", pos, "not a compressed container"
    pos += 1
    while pos + 2 <= len(data):
        header = data[pos] | data[pos + 1] << 8
        if (header >> 12) & 0b111 != 0b011:
            return bytes(out), pos, "bad chunk signature"
        chunk_end = min(len(data), pos + (header & 0x0FFF) + 3)
        pos += 2
        start = len(out)
        if not header & 0x8000:                 # stored chunk: 4096 raw bytes
            out += data[pos:pos + 4096]
            pos += 4096
        else:
            while pos < chunk_end:
                flags = data[pos]
                pos += 1
                if not flags:                   # eight bytes as they are
                    out += data[pos:min(pos + 8, chunk_end)]
                    pos += 8
                    continue
                for bit in range(8):
                    if pos >= chunk_end:
                        break
                    if not flags >> bit & 1:
                        out.append(data[pos])
                        pos += 1
                        continue
                    if pos + 2 > chunk_end:
                        return bytes(out), pos, "truncated copy token"
                    token = data[pos] | data[pos + 1] << 8
                    pos += 2
                    bits = max((len(out) - start - 1).bit_length(), 4)
                    length = (token & (0xFFFF >> bits)) + 3
                    src = len(out) - ((token >> (16 - bits)) + 1)
                    if src < start:
                        return bytes(out), pos, "copy token points before the chunk"
                    piece = out[src:src + length]
                    if len(piece) < length:     # it copies what it writes: the piece over and over
                        piece = (piece * (length // len(piece) + 1))[:length]
                    out += piece
            pos = min(pos, chunk_end)
        if len(out) > limit:
            return bytes(out[:limit]), pos, "expands past the size limit"
    return bytes(out), pos, ""


def module_offsets(dir_stream: bytes) -> dict:
    """Module stream name -> offset of its compressed source, from the decompressed dir stream."""
    out, pos, name = {}, 0, None
    while pos + 6 <= len(dir_stream):
        rid, size = struct.unpack_from("<HI", dir_stream, pos)
        pos += 6
        if rid == 0x0009:          # PROJECTVERSION: its size field says 4, but 6 bytes follow
            size = 6
        body = dir_stream[pos:pos + size]
        pos += size
        if rid == 0x001A:          # MODULESTREAMNAME (MBCS)
            name = body.decode("latin-1")
        elif rid == 0x0032 and name is not None:   # its Unicode twin, preferred
            name = body.decode("utf-16-le", "replace")
        elif rid == 0x0031 and name is not None and len(body) == 4:   # MODULEOFFSET
            out[name] = struct.unpack("<I", body)[0]
        elif rid == 0x002B:        # end of this module
            name = None
        elif rid == 0x0010:        # end of the dir stream
            break
    return out


_ATTRIBUT = re.compile(rb"\x00Attribut")


def _find_source(stream: bytes, limit: int) -> tuple[bytes, bool, int]:
    """No usable dir stream: find the compressed source the way olevba does, by the chunk that
    starts with 'Attribute VB_Name', which every module begins with. Returns the longest one if all
    are damaged, whether it is whole, and how much of the limit is left."""
    best, filled = b"", len(stream.rstrip(b"\0"))
    for m in _ATTRIBUT.finditer(stream):
        start = m.start() - 3       # container signature 0x01 and the 2-byte chunk header
        if start < 0 or stream[start] != 1:
            continue
        source, end, trouble = _unpacked(stream, start, MAX_SOURCE)
        limit -= max(len(source), end - start, 100)
        if not trouble or end >= filled:
            return source, True, limit
        best = max(best, source, key=len)
        if limit <= 0:
            break
    return best, False, limit


@dataclass
class Macros:
    modules: list = field(default_factory=list)     # (name, source bytes)
    notes: list = field(default_factory=list)       # what could not be read


def extract_vba(data: bytes) -> Macros:
    """VBA module sources from an OLE file. Hostile files produce notes, never exceptions."""
    found = Macros()
    try:
        ole = cfb.CompoundFile(data)
    except cfb.CfbError as e:
        found.notes.append(f"OLE structure unreadable ({e}): macros not checked")
        return found
    left = MAX_ALL_SOURCE
    try:
        for vba in ole.root.walk():
            if vba.name.upper() != "VBA":
                continue
            try:
                offsets = module_offsets(decompress(vba.stream("dir").read()))
            except Exception:  # noqa: BLE001 - damaged dir stream: fall back to searching
                offsets = {}
            for module in vba.streams:
                name = module.name
                if name.lower() == "dir" or name.upper() == "_VBA_PROJECT" or name.startswith("__SRP_"):
                    continue
                if len(found.modules) >= MAX_MODULES:
                    found.notes.append(f"more than {MAX_MODULES} VBA modules: the rest not checked")
                    return found
                if left <= 0:
                    found.notes.append(f"more than {MAX_ALL_SOURCE >> 20} MB of VBA source: the rest not checked")
                    return found
                raw = module.read()
                source, whole = b"", False
                if name in offsets:
                    source, end, trouble = _unpacked(raw, offsets[name], MAX_SOURCE)
                    left -= max(len(source), end - offsets[name])
                    whole = not trouble or not any(raw[end:])
                if not whole:
                    other, whole, left = _find_source(raw, left)
                    source = max(source, other, key=len)
                if not source:
                    if name in offsets:
                        found.notes.append(f"VBA module {name}: source unreadable")
                    continue
                if not whole:
                    found.notes.append(f"VBA module {name}: only partly readable")
                found.modules.append((module.path, source))
    except Exception as e:  # noqa: BLE001
        found.notes.append(f"VBA macros only partly read ({type(e).__name__}: {e})")
    if ole.damaged:
        found.notes.append("OLE structure damaged: parts of the file are missing")
    return found


# ---------------------------------------------------------------- macro heuristics

AUTO_EXEC = re.compile(rb"\b(auto_?open|autoexec|autoclose|auto_close|document_open|document_close|"
                       rb"documentopen|workbook_open|workbook_activate|workbook_beforeclose|"
                       rb"app_documentopen|presentation_open|slide_show_begin)\b")
DOWNLOAD = re.compile(rb"urldownloadtofile|msxml2\.(server)?xmlhttp|winhttp\.winhttprequest|"
                      rb"microsoft\.xmlhttp|internetexplorer\.application|\.responsebody|adodb\.stream")
RUN = re.compile(rb"\bshell\s*\(|wscript\.shell|shell\.application|\.run\b|\.exec\b|\.shellexecute\b|"
                 rb"\bshell\s+[\"a-z]|winmgmts:|win32_process|powershell|mshta|cmd(\.exe)?\s+/c|"
                 rb"executeexcel4macro|\bmacscript\b")
MEMORY = re.compile(rb"virtualalloc|rtlmovememory|createthread|writeprocessmemory|"
                    rb"enumsystemcodepages|enumdatetimeformats")
DROPS = re.compile(rb"savetofile|\bopen\s+(?=\S).{0,79}\S\s+for\s+(binary|output)|\bkill\s|\.createtextfile")
OBFUSCATION = re.compile(rb"\bchrw?\$?\s*\(")


def macro_findings(modules: list) -> list:
    """Judge the macros of one document together: the auto-start may sit in one module and the
    download in another."""
    if not modules:
        return []
    text = b"\n".join(src for _, src in modules).lower()
    out = [Finding("macro", "Document contains VBA macros", 1, f"{len(modules)} module(s)")]
    auto = AUTO_EXEC.search(text)
    traits = [label for rx, label in ((DOWNLOAD, "downloads"), (RUN, "starts programs"),
                                      (MEMORY, "calls Windows memory APIs"), (DROPS, "writes files"))
              if rx.search(text)]
    chr_calls = len(OBFUSCATION.findall(text))
    if chr_calls >= 50:
        traits.append(f"builds strings from {chr_calls} Chr() calls")
    if auto and {"downloads", "starts programs", "calls Windows memory APIs"} & set(traits):
        out.append(Finding("macro", "Macro runs on opening and " + ", ".join(traits), 4,
                           f"starts from {auto.group(0).decode()}", group=MACRO))
    elif auto and traits:
        out.append(Finding("macro", "Macro runs on opening and " + ", ".join(traits), 3,
                           f"starts from {auto.group(0).decode()}", group=MACRO, heuristic=True))
    elif traits:
        out.append(Finding("macro", "Macro that " + ", ".join(traits), 2, "but not on opening",
                           group=MACRO, heuristic=True))
    elif auto:
        out.append(Finding("macro", "Macro runs on opening", 2, auto.group(0).decode(),
                           group=MACRO, heuristic=True))
    return out


# ---------------------------------------------------------------- OOXML relationships

_RELATIONSHIP = xmltags.Tags("Relationship", "id", "type", "target", "targetmode", flags=re.I)
_CONTENT_TYPE = xmltags.Tags("Override|Default", "contenttype", "partname", "extension")
BAD_SCHEMES = ("ms-msdt:", "search-ms:", "ms-officecmd:", "mhtml:", "ms-excel:", "ms-word:", "ms-powerpoint:",
               "ms-appinstaller:", "file://", "\\\\")
FETCHED = ("attachedtemplate", "oleobject", "frame", "subdocument", "externallinkpath", "hyperlink")
MAX_PART = 64 << 20         # bytes read of one part
MAX_PARTS = 128 << 20       # bytes read of all the parts of a file
MAX_READS = 20_000          # times a part is read
PACKED = 200                # a part past MAX_PART that packs better than this is padding, not a document


class Package:
    """The parts of an Office 2007+ file, read within limits. Names ignore case, as in Office. Parts
    left unread are remembered: a few kilobytes of packed spaces can push a command past any limit."""

    def __init__(self, data: bytes | zips.Zip) -> None:
        self.zf = zips.open(data)
        self._infos = {info.filename: info for info in self.zf.infolist()}      # of two with one name, the last
        self.names = list(self._infos)
        self._any_case = {n.lower(): n for n in reversed(self.names)}
        self.left, self.reads = MAX_PARTS, MAX_READS
        self.unread: list[str] = []

    def find(self, name: str) -> str | None:
        return self._any_case.get(name.lower())

    def start(self, name: str, size: int | None = None) -> tuple[bytes, bool]:
        """A part up to size bytes, as far as the limits allow, and whether that is all of it. Nothing if it
        can't be read."""
        self.reads -= 1
        limit = min(size or MAX_PART, self.left if self.reads >= 0 else 0)
        try:
            data, _ = self.zf.content(self._infos[name], limit + 1)
        except Exception:  # noqa: BLE001 - damaged or encrypted: the archive check notes it
            return b"", True
        self.left -= min(len(data), limit)
        return data[:limit], len(data) <= limit

    def read(self, name: str | None) -> bytes:
        """What fits the limits of a part, or nothing if it isn't there or can't be read."""
        if name is None:
            return b""
        data, whole = self.start(name)
        if not whole:
            info = self._infos[name]
            if len(data) < MAX_PART or max(info.file_size, MAX_PART) > PACKED * info.compress_size:
                self.unread.append(name)
        return data

    @functools.cached_property
    def _types(self) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
        """The content types that [Content_Types].xml gives: those of parts, and those of the other parts with
        an extension."""
        parts, extensions = {}, {}
        for attrs in _CONTENT_TYPE.find(xmltags.decode(self.read(self.find("[Content_Types].xml")))):
            if "partname" in attrs:
                kinds = parts.setdefault(attrs["partname"].lstrip("/").lower(), set())
            else:
                kinds = extensions.setdefault(attrs.get("extension", "").lower(), set())
            if len(kinds) < 8:                      # one, unless the list contradicts itself
                kinds.add(attrs.get("contenttype", "")[:200].lower())
        return parts, extensions

    def kinds(self, name: str) -> set[str]:
        """A part's content type, by which Office tells what it holds, in lower case."""
        parts, extensions = self._types
        low = name.lower()
        return parts.get(low) or extensions.get(low.rpartition(".")[2]) or set()

    def relationships(self, name: str) -> Iterator[tuple[str, str, str]]:
        """What a part is related to in the package: the type of the relationship, in lower case, its id and the
        name of the other part."""
        folder, _, base = name.rpartition("/")
        for attrs in _relationships(self.read(self.find(posixpath.join(folder, "_rels", base + ".rels")))):
            target = self.find(posixpath.normpath(posixpath.join("/", folder, attrs.get("target", ""))).lstrip("/"))
            if target is not None:
                yield attrs.get("type", "").lower(), attrs.get("id", ""), target


def ooxml_findings(data: bytes | zips.Zip) -> list:
    """External relationships, Excel 4.0 macro sheets and DDE fields in an Office Open XML package
    (docx, xlsx, pptx ...)."""
    try:
        package = Package(data)
    except Exception:  # noqa: BLE001 - the archive check reports broken zips
        return []
    if package.find("[Content_Types].xml") is None:
        return []
    out = []
    for name in package.names:
        if not name.lower().endswith(".rels"):
            continue
        for attrs in _relationships(package.read(name)):
            if attrs.get("targetmode", "").lower() != "external":
                continue
            target = attrs.get("target", "")
            kind = attrs.get("type", "").rsplit("/", 1)[-1].lower()
            low = target.lower().strip()
            if low.startswith(BAD_SCHEMES[:4]) or "ms-msdt" in low or (kind == "oleobject" and low.endswith("!")):
                out.append(Finding("document", "Document opens an exploit-style link when loaded", 5,
                                   f"{kind} -> {target[:120]} (Follina-style, CVE-2022-30190)"))
            elif kind in ("attachedtemplate", "oleobject", "subdocument", "frame") and (
                    low.startswith(("http:", "https:", "ftp:")) or low.startswith(BAD_SCHEMES[4:])):
                out.append(Finding("document", f"Document fetches a remote {kind} when opened", 4,
                                   f"{target[:120]} (remote template injection, CVE-2017-0199 style)"))
    out += excel.ooxml_findings(package)
    out += fields.ooxml_findings((name, package.read(name)) for name in _word_parts(package))
    if package.unread:
        out.append(Finding("document", PADDED, 3,
                           f"{', '.join(package.unread[:3])}: only {MAX_PART >> 20} MB of a part and {MAX_PARTS >> 20} MB "
                           "of a file are read; a command could be hidden in the rest"))
    return out


def _relationships(xml: bytes):
    return _RELATIONSHIP.find(xmltags.decode(xml))


def _word_parts(package: Package) -> list:
    """The parts Word reads text from, found by their content types as Word finds them (the main
    document can be given any name)."""
    return [n for n in package.names if any("wordprocessingml" in k or "ms-word." in k for k in package.kinds(n))]


# ---------------------------------------------------------------- RTF

# Equation Editor's class name, as text or as the hex an RTF \objdata carries it in.
_EQUATION = re.compile(rb"equation\.3|4571756174696f6e2e33|0002ce02-0000-0000-c000-000000000046|"
                       rb"02ce020000000000c000000000000046", re.I)


def _control_word(low: bytes, word: bytes) -> bool:
    """Whether an RTF control word is in the document as one, not as text after an escaped
    backslash (the RTF specification writes "\\\\objupdate" to show it)."""
    at = low.find(word)
    while at >= 0:
        start = at
        while start > 0 and low[start - 1] == 0x5C:
            start -= 1
        if (at - start) % 2 == 0 and not low[at + len(word):at + len(word) + 1].isalpha():
            return True
        at = low.find(word, at + 1)
    return False


def rtf_findings(data: bytes) -> list:
    out = fields.rtf_findings(data)
    low = data.lower()
    if b"\\objdata" not in low and b"\\object" not in low:
        return out
    # RTF lets writers break hex up with whitespace, so look at a squeezed copy too.
    squeezed = re.sub(rb"[\s{}]+", b"", low[:8 << 20])
    if _EQUATION.search(low) or _EQUATION.search(squeezed):
        out.append(Finding("document", "RTF with an Equation Editor object", 4,
                           "the component behind CVE-2017-11882 and CVE-2018-0802"))
    if _control_word(low, b"\\objupdate"):
        out.append(Finding("document", "RTF object set to update itself on opening", 3,
                           "\\objupdate loads the embedded object without a click"))
    return out
