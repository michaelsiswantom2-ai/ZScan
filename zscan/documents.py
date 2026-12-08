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
"""
from __future__ import annotations

import io
import re
import struct
import zipfile
from dataclasses import dataclass, field

from .analysis import Finding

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

_REL = re.compile(rb"<Relationship\b[^>]*>", re.I)
_ATTR = re.compile(rb'(\w+)\s*=\s*"([^"]*)"')
BAD_SCHEMES = ("ms-msdt:", "search-ms:", "ms-officecmd:", "mhtml:", "ms-excel:", "ms-word:", "ms-powerpoint:",
               "ms-appinstaller:", "file://", "\\\\")
FETCHED = ("attachedtemplate", "oleobject", "frame", "subdocument", "externallinkpath", "hyperlink")


def ooxml_findings(data: bytes) -> list:
    """External relationships in an Office Open XML package (docx, xlsx, pptx ...)."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        names = zf.namelist()
    except Exception:  # noqa: BLE001 - the archive check reports broken zips
        return []
    if "[Content_Types].xml" not in names:
        return []
    out = []
    for name in names:
        if not name.endswith(".rels"):
            continue
        info = zf.getinfo(name)
        if info.file_size > 4 << 20 or info.flag_bits & 1:
            continue
        try:
            xml = zf.read(name)
        except Exception:  # noqa: BLE001
            continue
        for rel in _REL.findall(xml):
            attrs = {k.lower(): v for k, v in _ATTR.findall(rel)}
            if attrs.get(b"targetmode", b"").lower() != b"external":
                continue
            target = attrs.get(b"target", b"").decode("utf-8", "replace")
            kind = attrs.get(b"type", b"").decode("utf-8", "replace").rsplit("/", 1)[-1].lower()
            low = target.lower().strip()
            if low.startswith(BAD_SCHEMES[:4]) or "ms-msdt" in low or (kind == "oleobject" and low.endswith("!")):
                out.append(Finding("document", "Document opens an exploit-style link when loaded", 5,
                                   f"{kind} -> {target[:120]} (Follina-style, CVE-2022-30190)"))
            elif kind in ("attachedtemplate", "oleobject", "subdocument", "frame") and (
                    low.startswith(("http:", "https:", "ftp:")) or low.startswith(BAD_SCHEMES[4:])):
                out.append(Finding("document", f"Document fetches a remote {kind} when opened", 4,
                                   f"{target[:120]} (remote template injection, CVE-2017-0199 style)"))
    return out


# ---------------------------------------------------------------- RTF

# Equation Editor's class name, as text or as the hex an RTF \objdata carries it in.
_EQUATION = re.compile(rb"equation\.3|4571756174696f6e2e33|0002ce02-0000-0000-c000-000000000046|"
                       rb"02ce020000000000c000000000000046", re.I)


def rtf_findings(data: bytes) -> list:
    low = data.lower()
    if b"\\objdata" not in low and b"\\object" not in low:
        return []
    out = []
    # RTF lets writers break hex up with whitespace, so look at a squeezed copy too.
    squeezed = re.sub(rb"[\s{}]+", b"", low[:8 << 20])
    if _EQUATION.search(low) or _EQUATION.search(squeezed):
        out.append(Finding("document", "RTF with an Equation Editor object", 4,
                           "the component behind CVE-2017-11882 and CVE-2018-0802"))
    if b"\\objupdate" in low:
        out.append(Finding("document", "RTF object set to update itself on opening", 3,
                           "\\objupdate loads the embedded object without a click"))
    return out
