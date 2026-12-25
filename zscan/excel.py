"""Excel workbooks: Excel 4.0 macros, and DDE links that start other programs.

Nothing is opened in Excel and nothing runs. Excel saves a workbook in four ways:

- .xls (Excel 97-2003, and 5.0/95): records in the Workbook or Book stream of an OLE file (MS-XLS);
- .xlsx and .xlsm: XML parts in a zip file;
- .xlsb: binary records in the parts of such a zip file (MS-XLSB);
- SYLK (.slk), a text format from the 1980s that it still opens, with macros and without Protected
  View.

Excel 4.0 macros live in "macro sheets", not in a VBA project, so checks for VBA don't see them. They
came back as a malware favourite in 2020-2022 for that reason: a very hidden macro sheet whose
Auto_Open cell runs EXEC, or downloads with URLDownloadToFile.

A formula like =cmd|'/c calc.exe'!A1 is saved as a number that points into the workbook's list of links
to other files. The program and its arguments are read from that list; what they do is judged in
dde.py, which also reads the formulas in files that aren't zip or OLE.
"""
from __future__ import annotations

import html
import io
import itertools
import re
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from . import dde, xmltags
from .analysis import Finding
from .officecrypt import filepass

try:
    import olefile
except ImportError:      # optional at import time; the scanner says when it is missing
    olefile = None

MACRO = "macro"          # finding group: one document's macro traits count once, at their strongest
PADDED = "Document is padded past what can be checked"
SHEET_STATES = {0: "visible", 1: "hidden", 2: "very hidden"}
# No real workbook comes near these; one that reaches them is reported, since they could hide a command.
MAX_RECORDS = 2_000_000  # records read of one file
MAX_LINKS = 100_000      # links to other files
MAX_BOOKS = 1_000        # workbooks in an OLE file
MAX_BOOK_BYTES = 128 << 20
LINK_START = 64 << 10    # bytes read first of a part with a link

XLM_CALLS = re.compile(rb"\b(EXEC|CALL|REGISTER|URLDownloadToFile[AW]?|ShellExecute[AW]?|WinExec|"
                       rb"FOPEN|FWRITE|FORMULA\.FILL|SET\.NAME)\s*\(", re.I)
# The defined names whose macros run by themselves: more may follow, as in Auto_Open_2.
_START = re.compile(r"(?:_xlnm\.)?auto_(open|activate|close|deactivate)", re.I)
_START_CODES = {1: "open", 2: "close", 10: "activate", 11: "deactivate"}        # as built-in names of an .xls


@dataclass
class _Book:
    """What a file's workbooks hold, wherever it was found."""
    sheets: list[tuple[str, str]] = field(default_factory=list)     # Excel 4.0 macro sheets: name and state
    starts: set[str] = field(default_factory=set)                   # what makes them run by themselves
    calls: set[str] = field(default_factory=set)                    # and what they call
    links: list[dde.Link] = field(default_factory=list)
    left: int = field(default_factory=lambda: MAX_RECORDS)          # records that may still be read

    def name(self, text: str) -> None:
        """A defined name. Excel skips null characters in it."""
        if m := _START.match(text.replace("\0", "")):
            self.starts.add(m.group(1).lower())

    def link(self, service: str, topic: str) -> None:
        if len(self.links) < MAX_LINKS:
            self.links.append(dde.Link(service.replace("\0", ""), topic.replace("\0", "")))
        else:
            self.left = 0

    def search(self, text: bytes) -> None:
        self.calls |= {m.group(1).decode().upper() for m in XLM_CALLS.finditer(text)}

    def findings(self) -> list[Finding]:
        out = self._macros() if self.sheets else []
        out += dde.rate(self.links)
        if self.left <= 0:
            out.append(Finding("document", PADDED, 3, f"only {MAX_RECORDS:,} records and {MAX_LINKS:,} links of a workbook are "
                                                      "read; a command could be hidden in the rest"))
        return out

    def _macros(self) -> list[Finding]:
        shown = ", ".join(f"{dde.shown(name, 40)} ({state})" for name, state in self.sheets[:5])
        out = [Finding("macro", "Workbook contains Excel 4.0 (XLM) macro sheets", 3, shown, group=MACRO)]
        if hidden := [name for name, state in self.sheets if state != "visible"]:
            names = ", ".join(dde.shown(name, 40) for name in hidden[:5])
            out.append(Finding("macro", "Excel 4.0 macro sheet is hidden", 4,
                               f"{names}: hidden macro sheets are a classic malware layout", group=MACRO))
        for start, when in (("open", "opens"), ("activate", "opens"), ("close", "closes"), ("deactivate", "closes")):
            if start in self.starts:
                out.append(Finding("macro", f"Excel 4.0 macros run when the workbook {when} (Auto_{start.capitalize()})", 4,
                                   shown, group=MACRO))
        if self.calls:
            out.append(Finding("macro", "Excel 4.0 macros call programs, DLLs or downloads", 4,
                               ", ".join(sorted(self.calls))[:120], group=MACRO))
        return out


# ---------------------------------------------------------------- .xls

_BOF, _EOF = 0x0809, 0x000A                     # the start and the end of the workbook's own part, and of each sheet's
_BOUND_SHEET, _NAME, _SUP_BOOK, _EXTERN_SHEET, _EXTERN_NAME = 0x0085, 0x0018, 0x01AE, 0x0017, 0x0023
_READ = {_BOUND_SHEET, _NAME, _SUP_BOOK, _EXTERN_SHEET, _EXTERN_NAME}
_HEAD = struct.Struct("<HH")


def _records(stream: bytes, pos: int, book: _Book) -> Iterator[tuple[int, bytes]]:
    """The records to be read of the part of a stream that starts at pos."""
    depth, left = 0, book.left
    try:
        while pos + 4 <= len(stream) and left > 0:
            kind, size = _HEAD.unpack_from(stream, pos)
            pos += 4 + size
            left -= 1
            if kind in _READ:
                yield kind, stream[pos - size:pos]
            elif kind == _BOF:
                depth += 1
            elif kind == _EOF:
                depth -= 1
                if depth <= 0:                  # (a chart in a sheet is a part of its own)
                    return
    finally:
        book.left = min(book.left, left)


def _string(raw: bytes, length: int, old: bool) -> str:
    """A string in a record, as far as it goes. From Excel 97 on a byte in front says whether it is in
    UTF-16."""
    if old:
        return raw[:length].decode("cp1252", "replace")
    wide = raw[:1] and raw[0] & 1
    return raw[1:1 + length * (2 if wide else 1)].decode("utf-16-le" if wide else "latin-1", "replace")


def _read_part(stream: bytes, pos: int, old: bool, book: _Book) -> set[int]:
    """Reads the part of a stream that starts at pos, and returns where the parts of its sheets start."""
    places: set[int] = set()
    links: list[list] = []                      # what is linked to, and what its items are: 1 if DDE's, 2 if OLE objects
    for kind, body in _records(stream, pos, book):
        if kind == _BOUND_SHEET and len(body) > 6:
            place, state, what, length = struct.unpack_from("<IBBB", body)
            places.add(place)
            # It is a macro sheet if the list says so, or the start of its own part.
            if what == 1 or (stream[place:place + 2] == b"\x09\x08" and stream[place + 6:place + 8] == b"\x40\0"):
                book.sheets.append((_string(body[7:], length, old), SHEET_STATES.get(state & 3, "hidden")))
        elif kind == _NAME and len(body) > 14:
            name = _string(body[14:], body[3], old)
            if body[0] & 0x20:                  # one of Excel's own, kept as a code
                name = "auto_" + _START_CODES.get(ord(name[:1] or "\0"), "")
            book.name(name)
        elif kind == _EXTERN_NAME and links and body:
            links[-1][1] |= 2 if body[0] & 0x10 else 1
        elif kind == _SUP_BOOK:                 # (without a text it is the workbook itself, or add-in functions)
            links.append([_string(body[4:], int.from_bytes(body[2:4], "little"), False), 0])
        elif kind == _EXTERN_SHEET and old and body:
            links.append([_string(body[1:], body[0], True), 0])
        if len(links) > MAX_LINKS:
            book.left = 0
            break
    for text, items in links:
        service, mark, topic = text.replace("\0", "").partition("\3")
        if mark and service[:1] > "\x08" and items != 2:                # a code comes first in a path, or a sheet's name
            book.link(service, topic)
    return places


def _read_stream(stream: bytes, book: _Book) -> None:
    old = stream[4:6] == b"\0\5"                # Excel 5.0/95
    places = _read_part(stream, 0, old, book)
    if old:                                     # where each sheet has a list of links of its own
        for place in sorted(places):
            _read_part(stream, place, old, book)
    if book.sheets:
        book.search(stream)


def biff_findings(streams: Iterable[bytes], decrypted: bool = False, whole: bool = True) -> list[Finding]:
    """What the Workbook streams of one file hold; whole is false if it has more of them. In an encrypted
    workbook the names and links are encrypted too, so it is read only once decrypted (see officecrypt.py)."""
    book = _Book()
    for stream in streams:
        if decrypted or filepass(stream) is None:
            _read_stream(stream, book)
    if not whole:
        book.left = 0
    return book.findings()


def xls_findings(data: bytes) -> list[Finding]:
    """The workbook in an OLE file, and those embedded in it. (One saved for Excel 95 and 97 at once has two
    streams.)"""
    if olefile is None:
        return []
    streams, left, whole = [], MAX_BOOK_BYTES, True
    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            for path in ole.listdir():
                if path[-1].lower() not in ("workbook", "book"):
                    continue
                try:
                    left -= ole.get_size(path)
                    if left < 0 or len(streams) >= MAX_BOOKS:
                        whole = False
                        break
                    streams.append(ole.openstream(path).read())
                except Exception:  # noqa: BLE001 - damaged: there may be another
                    continue
    except Exception:  # noqa: BLE001 - damaged OLE: the macro check notes it
        pass
    return biff_findings(streams, whole=whole)


# ---------------------------------------------------------------- .xlsx, .xlsm and .xlsb

_SHEET = xmltags.Tags("sheet", "name", "state", "id", flags=re.I)
_DEFINED_NAME = xmltags.Tags("definedName", "name", flags=re.I)
_LINKED = re.compile(xmltags.start("ddeLink|externalBook|oleLink"))
_SERVICE = frozenset(("ddeservice", "ddetopic"))
_XML_STATES = {"visible": "visible", "veryhidden": "very hidden"}
REL_NAMESPACES = {"http://schemas.openxmlformats.org/officeDocument/2006/relationships",
                  "http://purl.oclc.org/ooxml/officeDocument/relationships"}
_BUNDLE_SHEET, _BIN_NAME, _BEGIN_SUP_BOOK = 0x9C, 0x27, 0x168       # records of an .xlsb


def _bin_records(data: bytes, book: _Book) -> Iterator[tuple[int, int, int]]:
    """The records of an .xlsb part: type, and where the body starts and ends. Type and size are numbers
    of 7 bits to a byte."""
    pos, left = 0, book.left
    try:
        while pos + 1 < len(data) and left > 0:
            left -= 1
            kind = data[pos]
            pos += 1
            if kind & 0x80:
                kind = kind & 0x7F | (data[pos] & 0x7F) << 7
                pos += 1
            size = shift = 0
            while pos < len(data) and shift < 28:
                byte = data[pos]
                pos += 1
                size |= (byte & 0x7F) << shift
                shift += 7
                if byte < 0x80:
                    break
            yield kind, pos, pos + size
            pos += size
    finally:
        book.left = min(book.left, left)


def _wide(data: bytes, pos: int, end: int) -> tuple[str, int]:
    """A string in such a record, as far as it goes, and where it ends."""
    size = int.from_bytes(data[pos:min(pos + 4, end)], "little")
    if size == 0xFFFFFFFF:                      # no string
        return "", pos + 4
    return data[pos + 4:min(pos + 4 + 2 * size, end)].decode("utf-16-le", "replace"), pos + 4 + 2 * size


def _workbook_part(data: bytes, macro_ids: set[str], book: _Book) -> None:
    """The sheets a workbook lists, macro sheets by the ids of their relationships, and its names."""
    if xmltags.IS_XML.match(data):
        xml = xmltags.decode(data)
        for attrs in _SHEET.find(xml, xmltags.prefixes(xml, REL_NAMESPACES)):               # its id is r:id
            if attrs.get("id") in macro_ids:
                state = attrs.get("state", "visible").lower()
                book.sheets.append((attrs.get("name", "?"), _XML_STATES.get(state, "hidden")))
        for attrs in _DEFINED_NAME.find(xml):
            book.name(attrs.get("name", ""))
        return
    for kind, pos, end in _bin_records(data, book):
        if kind == _BUNDLE_SHEET:
            rel_id, after = _wide(data, pos + 8, end)
            if rel_id in macro_ids:
                state = int.from_bytes(data[pos:pos + 4], "little")
                book.sheets.append((_wide(data, after, end)[0], SHEET_STATES.get(state & 3, "hidden")))
        elif kind == _BIN_NAME:
            book.name(_wide(data, pos + 9, end)[0])


def _link_part(data: bytes, whole: bool, book: _Book) -> bool:
    """Adds the DDE link of an external link part to the book. False if it doesn't say what it links to,
    as far as it goes."""
    if xmltags.IS_XML.match(data):
        xml = xmltags.without_sections(xmltags.decode(data))
        found = False
        for m in itertools.islice(_LINKED.finditer(xml), 100):
            if m.group(1):                      # the tag that closes it
                continue
            attrs, _, end = xmltags.read(xml, m.end(), _SERVICE)
            if not whole and xml[end - 1:end] != ">":
                return False
            found = True
            if "ddeservice" in attrs:
                book.link(attrs["ddeservice"], attrs.get("ddetopic", ""))
        if found:
            return True
    for kind, pos, end in _bin_records(data, book):
        if kind == _BEGIN_SUP_BOOK:
            if end > len(data) and not whole:
                return False
            if data[pos:pos + 2] == b"\1\0":    # DDE; 0 is a workbook, 2 an OLE object
                service, after = _wide(data, pos + 2, end)
                book.link(service, _wide(data, after, end)[0])
            return True
    return False


def _is_workbook(kind: str) -> bool:
    return kind.endswith((".main", ".main+xml")) and ("spreadsheetml" in kind or "ms-excel" in kind)


def ooxml_findings(package) -> list[Finding]:
    """What a workbook of Excel 2007 or later holds, from its package (a documents.Package). Excel finds
    the parts by their content types and relationships, whatever they are called; those in the usual
    folders count too."""
    book = _Book()
    links, macros = {}, {}                      # parts, in order
    workbooks = {}                              # and the ids and parts of a workbook's relationships
    for name in package.names:
        low, kinds = name.lower(), package.kinds(name)
        if low.endswith(".rels"):
            continue
        if low.startswith("xl/externallinks/") or any("externallink" in k for k in kinds):
            links[name] = None
        elif any("macrosheet" in k for k in kinds) or (low.startswith(("xl/macrosheets/", "xl/intlmacrosheets/"))
                                                       and not any("binindex" in k for k in kinds)):
            macros[name] = None
        elif low in ("xl/workbook.xml", "xl/workbook.bin") or any(map(_is_workbook, kinds)):
            workbooks[name] = []
    for name, targets in workbooks.items():
        for kind, rel_id, part in package.relationships(name):
            if "externallink" in kind:
                links[part] = None
            elif "macrosheet" in kind:
                macros[part] = None
            targets.append((rel_id, part))
    if macros:
        for name, targets in workbooks.items():
            _workbook_part(package.read(name), {rel_id for rel_id, part in targets if part in macros}, book)
        book.sheets = book.sheets or [(name.rpartition("/")[2], "visible") for name in macros]
        for name in macros:
            sheet = package.read(name)
            if xmltags.IS_XML.match(sheet):
                book.search(html.unescape(xmltags.decode(sheet)).encode("utf-8", "replace"))
    for name in links:
        for size in (LINK_START, None):         # a link is at the start, before what the cells of the other file held
            data, whole = package.start(name, size)
            if _link_part(data, whole, book) or whole or book.left <= 0:
                break
        else:
            package.unread.append(name)
        if book.left <= 0:
            break
    return book.findings()


# ---------------------------------------------------------------- SYLK

_MACRO_SHEET = re.compile(r"\nO;(?:[^\n]*;)?E(?=[;\n]|\Z)")                    # the sheet's options: E, a macro sheet
_NAME_RECORD = re.compile(r"\nNN(;[^\n]*)")
_NAME_FIELD = re.compile(r";N([^;\n]*)")
_EXPRESSION = re.compile(r";E(?=[^;\n]*[(\x1b])([^;\n]*)")


def sylk_findings(data: bytes) -> list[Finding]:
    """The macros of a SYLK file. Names of Excel's own are in the language of the Excel that saved it, but
    all start with "auto_" (Auto_openen in Dutch)."""
    text = dde.sylk_text(data)
    if not _MACRO_SHEET.search(text):
        return []
    book = _Book(sheets=[("SYLK sheet", "visible")])
    names = itertools.chain.from_iterable(_NAME_FIELD.finditer(m.group(1)) for m in _NAME_RECORD.finditer(text))
    for m in itertools.islice(names, book.left):
        book.left -= 1
        name = dde.sylk_field(m.group(1))
        if name.lower().startswith("auto_"):
            book.name(name if _START.match(name) else "auto_open")
    for m in itertools.islice(_EXPRESSION.finditer(text), book.left):
        book.left -= 1
        book.search(dde.sylk_field(m.group(1)).encode("utf-8", "replace"))
    return book.findings()
