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

Word fields that run commands through DDE are read in fields.py.
"""
from __future__ import annotations

import html
import io
import re
import struct
from dataclasses import dataclass, field

from . import fields, xmltags, zips
from .analysis import Finding
from .officecrypt import filepass

try:
    import olefile
except ImportError:      # optional at import time; the scanner says when it is missing
    olefile = None

MACRO = "macro"          # finding group: one document's macro traits count once, at their strongest
MAX_SOURCE = 4 << 20     # decompressed source per module
MAX_MODULES = 500


# ---------------------------------------------------------------- MS-OVBA decompression

class CompressionError(ValueError):
    pass


def decompress(data: bytes, limit: int = MAX_SOURCE) -> bytes:
    """MS-OVBA 2.4.1 CompressedContainer -> bytes. Raises CompressionError on malformed input."""
    if not data or data[0] != 1:
        raise CompressionError("not a compressed container")
    out = bytearray()
    pos = 1
    while pos + 2 <= len(data):
        header = int.from_bytes(data[pos:pos + 2], "little")
        if (header >> 12) & 0b111 != 0b011:
            raise CompressionError("bad chunk signature")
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
                for bit in range(8):
                    if pos >= chunk_end:
                        break
                    if not flags >> bit & 1:
                        out.append(data[pos])
                        pos += 1
                        continue
                    if pos + 2 > chunk_end:
                        raise CompressionError("truncated copy token")
                    token = int.from_bytes(data[pos:pos + 2], "little")
                    pos += 2
                    bits = max((len(out) - start - 1).bit_length(), 4)
                    length = (token & (0xFFFF >> bits)) + 3
                    src = len(out) - ((token >> (16 - bits)) + 1)
                    if src < start:
                        raise CompressionError("copy token points before the chunk")
                    for i in range(length):          # may overlap itself, so byte by byte
                        out.append(out[src + i])
        if len(out) > limit:
            raise CompressionError("expands past the size limit")
    return bytes(out)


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


def _find_source(stream: bytes) -> bytes | None:
    """No usable dir stream: find the compressed source the way olevba does, by the chunk that
    starts with 'Attribute VB_Name', which every module begins with."""
    for m in _ATTRIBUT.finditer(stream):
        start = m.start() - 3       # container signature 0x01 and the 2-byte chunk header
        if start >= 0 and stream[start] == 1:
            try:
                return decompress(stream[start:])
            except CompressionError:
                continue
    return None


@dataclass
class Macros:
    modules: list = field(default_factory=list)     # (name, source bytes)
    notes: list = field(default_factory=list)       # what could not be read


def extract_vba(data: bytes) -> Macros:
    """VBA module sources from an OLE file. Hostile files produce notes, never exceptions."""
    found = Macros()
    if olefile is None:
        found.notes.append("olefile not installed: VBA macros not extracted")
        return found
    try:
        ole = olefile.OleFileIO(io.BytesIO(data))
    except Exception as e:  # noqa: BLE001 - not an OLE file after all, or a broken one
        found.notes.append(f"OLE structure unreadable ({type(e).__name__}): macros not checked")
        return found
    try:
        streams = ole.listdir(streams=True, storages=False)
        projects = {tuple(p[:-1]) for p in streams if len(p) >= 2 and p[-2].upper() == "VBA"}
        for vba in sorted(projects):
            try:
                offsets = module_offsets(decompress(ole.openstream(list(vba) + ["dir"]).read()))
            except Exception:  # noqa: BLE001 - damaged dir stream: fall back to searching
                offsets = {}
            names = {p[len(vba)] for p in streams if len(p) == len(vba) + 1 and tuple(p[:-1]) == vba}
            for name in sorted(names):
                if name.lower() == "dir" or name.upper() == "_VBA_PROJECT" or name.startswith("__SRP_"):
                    continue
                if len(found.modules) >= MAX_MODULES:
                    found.notes.append(f"more than {MAX_MODULES} VBA modules: the rest not checked")
                    return found
                raw = ole.openstream(list(vba) + [name]).read()
                source = None
                if name in offsets:
                    try:
                        source = decompress(raw[offsets[name]:])
                    except CompressionError:
                        source = None
                if source is None:
                    source = _find_source(raw)
                if source is None:
                    if name in offsets:
                        found.notes.append(f"VBA module {name}: source unreadable")
                    continue
                found.modules.append(("/".join(list(vba) + [name]), source))
    except Exception as e:  # noqa: BLE001
        found.notes.append(f"VBA macros only partly read ({type(e).__name__}: {e})")
    finally:
        ole.close()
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
DROPS = re.compile(rb"savetofile|\bopen\s+.{1,80}\s+for\s+(binary|output)|\bkill\s|\.createtextfile")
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
PADDED = 200                # a part past MAX_PART that packs better than this is padding, not a document


class Package:
    """The parts of an Office 2007+ file, read within limits. Names ignore case, as in Office. Parts
    left unread are remembered: a few kilobytes of packed spaces can push a command past any limit."""

    def __init__(self, data: bytes | zips.Zip) -> None:
        self.zf = zips.open(data)
        self.names = self.zf.namelist()
        self.left = MAX_PARTS
        self.unread: list[str] = []

    def find(self, name: str) -> str | None:
        return next((n for n in self.names if n.lower() == name.lower()), None)

    def read(self, name: str | None) -> bytes:
        """What fits the limits of a part, or nothing if it isn't there or can't be read."""
        if name is None:
            return b""
        info = self.zf.getinfo(name)
        limit = min(MAX_PART, self.left)
        try:
            data, _ = self.zf.content(info, limit + 1)
        except Exception:  # noqa: BLE001 - damaged or encrypted: the archive check notes it
            return b""
        if len(data) > limit:
            data = data[:limit]
            if limit == self.left or max(info.file_size, limit) > PADDED * info.compress_size:
                self.unread.append(name)
        self.left -= len(data)
        return data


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
    out += ooxml_xlm_findings(package)
    out += fields.ooxml_findings((name, package.read(name)) for name in _word_parts(package))
    if package.unread:
        out.append(Finding("document", "Document is padded past what can be checked", 3,
                           f"{', '.join(package.unread[:3])}: only {MAX_PART >> 20} MB of a part and {MAX_PARTS >> 20} MB "
                           "of a file are read; a command could be hidden in the rest"))
    return out


def _relationships(xml: bytes):
    return _RELATIONSHIP.find(xmltags.decode(xml))


def _word_parts(package: Package) -> list:
    """The parts Word reads text from, found by their content types as Word finds them (the main
    document can be given any name)."""
    parts, extensions = set(), set()
    for attrs in _CONTENT_TYPE.find(xmltags.decode(package.read(package.find("[Content_Types].xml")))):
        kind = attrs.get("contenttype", "").lower()
        if "wordprocessingml" not in kind and "ms-word." not in kind:
            continue
        if "partname" in attrs:
            parts.add(attrs["partname"].lstrip("/").lower())
        elif "extension" in attrs:
            extensions.add(attrs["extension"].lower())
    return [n for n in package.names
            if (low := n.lower()) in parts or ("." in low and low.rsplit(".", 1)[-1] in extensions)]


# ---------------------------------------------------------------- Excel 4.0 (XLM) macros

# Excel 4.0 macros live in "macro sheets", not in a VBA project, so VBA checks don't see them.
# They came back as a malware favourite in 2020-2022 because many filters only looked for VBA:
# a very hidden macro sheet whose Auto_Open cell runs EXEC or downloads with URLDownloadToFile.
SHEET_STATES = {0: "visible", 1: "hidden", 2: "very hidden"}
XLM_CALLS = re.compile(rb"\b(EXEC|CALL|REGISTER|URLDownloadToFile[AW]?|ShellExecute[AW]?|WinExec|"
                       rb"FOPEN|FWRITE|FORMULA\.FILL|SET\.NAME)\s*\(", re.I)


def _xlm_verdict(macro_sheets: list, auto_open: bool, calls: set) -> list:
    """macro_sheets: [(name, state)]."""
    if not macro_sheets:
        return []
    hidden = [n for n, st in macro_sheets if st != "visible"]
    shown = ", ".join(f"{n} ({st})" for n, st in macro_sheets[:5])
    out = [Finding("macro", "Workbook contains Excel 4.0 (XLM) macro sheets", 3, shown, group=MACRO)]
    if hidden:
        out.append(Finding("macro", "Excel 4.0 macro sheet is hidden", 4,
                           f"{', '.join(hidden[:5])}: hidden macro sheets are a classic malware layout",
                           group=MACRO))
    if auto_open:
        out.append(Finding("macro", "Excel 4.0 macros run when the workbook opens (Auto_Open)", 4,
                           shown, group=MACRO))
    if calls:
        out.append(Finding("macro", "Excel 4.0 macros call programs, DLLs or downloads", 4,
                           ", ".join(sorted(calls))[:120], group=MACRO))
    return out


def biff_xlm_findings(workbook: bytes, decrypted: bool = False) -> list:
    """XLM macro sheets in a BIFF8 Workbook stream (.xls). In an encrypted workbook the sheet list
    and names are encrypted too, so they are read only once decrypted (see officecrypt.py)."""
    if not decrypted and filepass(workbook) is not None:
        return []
    sheets, auto_open, pos = [], False, 0
    while pos + 4 <= len(workbook):
        rtype, size = struct.unpack_from("<HH", workbook, pos)
        body = workbook[pos + 4:pos + 4 + size]
        pos += 4 + size
        if rtype == 0x0085 and len(body) >= 8:         # BoundSheet8
            state, kind = body[4] & 3, body[5]
            cch, high = body[6], body[7] & 1
            raw = body[8:8 + cch * (2 if high else 1)]
            name = raw.decode("utf-16-le" if high else "latin-1", "replace")
            if kind == 1:                              # 1: macro sheet (0 worksheet, 2 chart, 6 VBA module)
                sheets.append((name, SHEET_STATES.get(state, "hidden")))
        elif rtype == 0x0018 and len(body) >= 16:      # Lbl (defined name)
            builtin = struct.unpack_from("<H", body, 0)[0] & 0x20
            if builtin and body[15:16] == b"\x01":       # built-in name 1: Auto_Open
                auto_open = True
            elif not builtin and body[15:15 + 9].lower() == b"auto_open":
                auto_open = True
    calls = {m.group(1).decode().upper() for m in XLM_CALLS.finditer(workbook)}
    return _xlm_verdict(sheets, auto_open, calls)


def xls_xlm_findings(data: bytes) -> list:
    if olefile is None:
        return []
    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            for name in ("Workbook", "Book"):
                if ole.exists(name):
                    return biff_xlm_findings(ole.openstream(name).read())
    except Exception:  # noqa: BLE001 - damaged OLE: the macro check notes it
        pass
    return []


_SHEET = xmltags.Tags("sheet", "name", "state", "id", flags=re.I)
_DEFINED_NAME = xmltags.Tags("definedName", "name", flags=re.I)
_AUTO_OPEN = re.compile(r"(?:_xlnm\.)?auto_open", re.I)
REL_NAMESPACES = {"http://schemas.openxmlformats.org/officeDocument/2006/relationships",
                  "http://purl.oclc.org/ooxml/officeDocument/relationships"}


def ooxml_xlm_findings(package: Package) -> list:
    macro_parts = [n for n in package.names if n.lower().startswith(("xl/macrosheets/", "xl/intlmacrosheets/"))
                   and n.lower().endswith(".xml")]
    if not macro_parts:
        return []
    workbook = xmltags.decode(package.read(package.find("xl/workbook.xml")))
    macro_ids = {attrs.get("id", "") for attrs in _relationships(package.read(package.find("xl/_rels/workbook.xml.rels")))
                 if "macrosheet" in attrs.get("type", "").lower() or "macrosheets/" in attrs.get("target", "").lower()}
    sheets = []
    for attrs in _SHEET.find(workbook, xmltags.prefixes(workbook, REL_NAMESPACES)):         # its id is r:id
        if attrs.get("id") in macro_ids:
            state = attrs.get("state", "visible")
            sheets.append((attrs.get("name", "?"), {"veryhidden": "very hidden"}.get(state.lower(), state)))
    if not sheets:
        sheets = [(n.rsplit("/", 1)[-1], "visible") for n in macro_parts]
    auto_open = any(_AUTO_OPEN.match(attrs.get("name", "")) for attrs in _DEFINED_NAME.find(workbook))
    calls = set()
    for n in macro_parts[:20]:
        sheet = html.unescape(xmltags.decode(package.read(n))).encode("utf-8", "replace")
        calls |= {m.group(1).decode().upper() for m in XLM_CALLS.finditer(sheet)}
    return _xlm_verdict(sheets, auto_open, calls)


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
