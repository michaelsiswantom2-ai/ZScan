"""Word fields that run commands: DDE and DDEAUTO.

A field is an instruction in a Word document that Word evaluates to make text: a page number, a
date, a merged address. DDE and DDEAUTO fields ask another program for data over Dynamic Data
Exchange, and when that program isn't running Word offers to start it, with the field's topic as
its command line. In 2017 this became a way to run commands from documents without macros:
DDEAUTO c:\\windows\\system32\\cmd.exe "/k powershell ...". A DDEAUTO field updates as the document
opens, a DDE field whenever fields are updated (or as it opens, when marked to).

Fields are read where Word keeps them, and nothing is run:
- Word 2007+ (.docx, .docm, .dotx ...) and Word XML: w:fldSimple, and w:fldChar runs with
  w:instrText between them, in every Word part of the package, under any namespace prefix;
- Word 97-2003 (.doc): the document's text, from its piece table, between the field characters
  0x13, 0x14 and 0x15;
- RTF: {\\field{\\*\\fldinst ...}{\\fldrslt ...}}, however many control words break the text up.

A field inside another's instruction stands for its value: QUOTE fields are evaluated the way Word
does (text, or character codes, a known way to hide the command), others stand for the result
stored with them.
"""
from __future__ import annotations

import html
import re
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field as dfield

from . import xmltags
from .analysis import Finding
from .lnk import INTERPRETERS

try:
    import olefile
except ImportError:      # optional at import time; the scanner says when it is missing
    olefile = None

GROUP = "dde"
RUNS_COMMAND = "Document runs a command through DDE"
STARTS_PROGRAM = "Document starts a program through DDE"
OFFICE_LINK = "Document has a DDE link to Office data"
TOO_COMPLEX = "Document has fields too complex to read"
# DDE services Office itself answers to: a link to a workbook or another document's data.
OFFICE_SERVICES = {"excel", "winword", "msaccess", "powerpnt", "powerpoint", "msproject", "visio", "outlook"}

# No real document comes near these; one that reaches them is reported, since they could hide a field.
MAX_FIELDS = 100_000        # fields read from one document
MAX_NESTING = 32            # fields evaluated inside fields
MAX_EVALUATED = 16 << 20    # characters of nested fields evaluated in one document
MAX_INSTRUCTION = 32 << 10  # characters of one instruction or result
MAX_TEXT = 64 << 20         # characters of a .doc's text
MAX_GROUPS = 10_000         # RTF groups followed
MAX_SHOWN = 240             # characters of a command that are shown

_INTERPRETER = re.compile(r"(?:^|[\\/\s\"'])(" + "|".join(INTERPRETERS) + r")(?:\.exe)?(?=$|[\s\"'])", re.I)
_PROGRAM_PATH = re.compile(r"[\\/]|\.(?:exe|com|bat|cmd|scr|pif)\b", re.I)
_SWITCH = re.compile(r"\\[A-Za-z*@#!]")
_TYPE = re.compile(r"\s*\"?\s*(\w+)")


class Budget:
    """How much nested evaluation one document gets. Without it, a crafted chain of QUOTE fields
    around a long text makes a scan take minutes."""

    def __init__(self) -> None:
        self.left = MAX_EVALUATED
        self.spent = False                          # a limit was reached: something was not evaluated


@dataclass
class Field:
    """A field: its instruction (text, and the fields nested in it) and the result Word stored."""
    parts: list = dfield(default_factory=list)
    result: str = ""
    in_result: bool = False
    dirty: bool = False     # marked to update as the document opens
    size: int = 0
    known: str | None = None        # its value, once worked out

    def add_instruction(self, text: str) -> None:
        if self.size < MAX_INSTRUCTION:
            self.parts.append(text[:MAX_INSTRUCTION - self.size])
            self.size += len(text)

    def add_result(self, text: str) -> None:
        if len(self.result) < MAX_INSTRUCTION:
            self.result += text[:MAX_INSTRUCTION - len(self.result)]

    def instruction(self, depth: int = 0, budget: Budget | None = None) -> str:
        """The instruction as Word reads it, the fields nested in it replaced by their values."""
        out, n = [], 0
        for p in self.parts:
            # A nested field's value is text as it is: its backslashes are not escapes.
            s = p.value(depth + 1, budget).replace("\\", "\\\\") if isinstance(p, Field) else p
            out.append(s)
            n += len(s)
            if n >= MAX_INSTRUCTION:
                break
        return "".join(out)[:MAX_INSTRUCTION]

    def built(self) -> bool:
        return any(isinstance(p, Field) for p in self.parts)

    def value(self, depth: int, budget: Budget | None = None) -> str:
        """What the field stands for inside another: a QUOTE field's text, else its stored result."""
        if self.known is None:
            if depth > MAX_NESTING or (budget is not None and budget.left <= 0):
                if budget is not None:
                    budget.spent = True
                self.known = self.result
            else:
                self.known = self._evaluate(depth, budget)
        return self.known

    def _evaluate(self, depth: int, budget: Budget | None) -> str:
        text = self.instruction(depth, budget)
        if budget is not None:
            budget.left -= len(text)
        m = _TYPE.match(text)
        if m is None or m.group(1).upper() != "QUOTE":
            return self.result
        args = arguments(text)[1:]
        if args and all(re.fullmatch(r"\d{1,7}", w) for w in args):
            return "".join(chr(int(w)) for w in args if 0 < int(w) < 0x110000)
        return " ".join(args)


class Reader:
    """Builds fields from begin, separate, end and text events in document order."""

    def __init__(self) -> None:
        self.fields: list[Field] = []
        self.stack: list[Field] = []

    def begin(self) -> Field | None:
        if len(self.fields) >= MAX_FIELDS:
            return None
        f = Field()
        if self.stack and not self.stack[-1].in_result:
            self.stack[-1].parts.append(f)
        self.fields.append(f)
        self.stack.append(f)
        return f

    def separate(self) -> None:
        if self.stack:
            self.stack[-1].in_result = True

    def end(self) -> None:
        if self.stack:
            self.stack.pop()

    def text(self, text: str) -> None:
        if self.stack and text:
            f = self.stack[-1]
            f.add_result(text) if f.in_result else f.add_instruction(text)


def arguments(instruction: str) -> list[str]:
    r"""The words of a field instruction: text in quotes is one word, and \\ stands for a backslash
    (\" for a quote). Switches (\a, \*) are words of their own, as they are written."""
    out = []
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"?|((?:[^\s"\\]|\\.)+)', instruction, re.S):
        word = m.group(1) if m.group(1) is not None else m.group(2)
        out.append(word if m.group(2) is not None and _SWITCH.match(word) else re.sub(r"\\(.)", r"\1", word, flags=re.S))
    return out


# ---------------------------------------------------------------- Word 2007+ and Word XML

_XML = re.compile(xmltags.start("fldChar|instrText|fldSimple|t") + r"|<!\[CDATA\[|<!--")
_XML_TEXT = re.compile(r"<!\[CDATA\[(.*?)\]\]>|<!--.*?-->|&#?\w{1,32};|<[^<>]*>", re.S)
_WANTED = frozenset(("fldchartype", "dirty", "instr"))
_UPDATE_FIELDS = xmltags.Tags("updateFields", "val")
WORD_NAMESPACES = {"http://schemas.openxmlformats.org/wordprocessingml/2006/main",      # Office 2007 and later
                   "http://purl.oclc.org/ooxml/wordprocessingml/main",                  # ISO 29500 Strict
                   "http://schemas.microsoft.com/office/word/2003/wordml"}
_TRUE = ("true", "1", "on")


def _xml_text(xml: str, start: int, end: int) -> str:
    """The text of an element between start and end, up to the length of an instruction: without
    comments and tags, CDATA sections as they are, and references decoded."""
    out, left = [], MAX_INSTRUCTION
    for m in _XML_TEXT.finditer(xml, start, end):
        text = xml[start:m.start()]
        if m.group(1) is not None:
            text += m.group(1)
        elif m.group(0).startswith("&"):
            text += html.unescape(m.group(0))
        out.append(text)
        start = m.end()
        left -= len(text)
        if left <= 0:
            break
    else:
        out.append(xml[start:end])
    return "".join(out)


def _updates(xml: str) -> bool:
    """Whether a settings part asks for all fields to update as the document opens."""
    word = xmltags.prefixes(xml, WORD_NAMESPACES)
    return any(a.get("val", "true").lower() in _TRUE for a in _UPDATE_FIELDS.find(xml, word))


def xml_fields(xml: str) -> list[Field]:
    """The fields in WordprocessingML: a part of a .docx, or a whole Word XML document."""
    word = xmltags.prefixes(xml, WORD_NAMESPACES)
    r = Reader()
    simple: list[bool] = []         # for each field begun: is it a w:fldSimple
    text_at: tuple | None = None    # an open w:instrText or w:t: (its name, where its text starts)
    pos = 0
    while True:
        m = _XML.search(xml, pos)
        if m is None:
            break
        pos = m.end()
        tag = m.group(0)
        if tag in ("<![CDATA[", "<!--"):        # text, not markup: read with the element around it
            end = xml.find("]]>" if tag == "<![CDATA[" else "-->", pos)
            if end < 0:
                break
            pos = end + 3
            continue
        closing, prefix, name = m.groups()
        if prefix is not None and prefix not in word:       # not Word's markup: Word skips it
            continue
        a, empty, pos = xmltags.read(xml, pos, _WANTED, word)
        if name in ("instrText", "t"):
            if not closing and not empty:
                text_at = (name, pos)
            elif closing and text_at and text_at[0] == name:
                f = r.stack[-1] if r.stack else None
                if f is not None and (f.in_result if name == "t" else not f.in_result):
                    r.text(_xml_text(xml, text_at[1], m.start()))
                text_at = None
            continue
        if closing:
            if name == "fldSimple" and simple and simple[-1]:
                r.end()
                simple.pop()
            continue
        if name == "fldChar":
            kind = a.get("fldchartype", "").lower()
            if kind == "begin":
                f = r.begin()
                if f is not None:
                    f.dirty = a.get("dirty", "").lower() in _TRUE
                    simple.append(False)
            elif kind == "separate":
                r.separate()
            elif kind == "end" and simple and not simple[-1]:
                r.end()
                simple.pop()
        elif name == "fldSimple":
            f = r.begin()
            if f is not None:
                f.add_instruction(a.get("instr", ""))
                f.dirty = a.get("dirty", "").lower() in _TRUE
                f.in_result = True                  # what the element holds is the result
                if empty:
                    r.end()
                else:
                    simple.append(True)
    return r.fields


def ooxml_findings(parts: Iterable[tuple[str, bytes]]) -> list[Finding]:
    """DDE fields in the Word parts of an Office 2007+ package: (name, XML) pairs."""
    fields, updates = [], False
    for _name, xml in parts:
        wide = xmltags.wide(xml)                    # the byte checks below don't see names in UTF-16
        if wide or b"pdateFields" in xml:
            updates = updates or _updates(xmltags.decode(xml))
        if wide or b"instrText" in xml or b"fldSimple" in xml:
            fields += xml_fields(xmltags.decode(xml))
    return rate(fields, updates)


def is_word_xml(data: bytes) -> bool:
    """A Word 2003 XML or Word 2007 XML (flat package) document, which Word opens from a .xml file
    (or from one renamed .doc)."""
    head = xmltags.decode(data[:4096])
    return ("progid=\"Word.Document\"" in head or "progid='Word.Document'" in head or "wordDocument" in head
            or "/office/2006/xmlPackage" in head)


def word_xml_findings(data: bytes) -> list[Finding]:
    xml = xmltags.decode(data)
    return rate(xml_fields(xml), _updates(xml))


# ---------------------------------------------------------------- Word 97-2003

def doc_text(ole) -> str | None:
    """A Word 97-2003 document's text (main text, footnotes, headers, comments, text boxes), in the
    order of its piece table (MS-DOC 2.4.1). None when it can't be read, or is encrypted."""
    try:
        wd = ole.openstream("WordDocument").read()
        ident, nfib = struct.unpack_from("<HH", wd, 0)
        flags, = struct.unpack_from("<H", wd, 0x0A)
        if ident != 0xA5EC or nfib < 0xC1 or flags & 0x0100:     # Word 97 and later, not encrypted
            return None
        pos = 32
        csw, = struct.unpack_from("<H", wd, pos)
        pos += 2 + csw * 2
        cslw, = struct.unpack_from("<H", wd, pos)
        pos += 2 + cslw * 4
        pairs, = struct.unpack_from("<H", wd, pos)
        if pairs <= 33:
            return None
        fc_clx, lcb_clx = struct.unpack_from("<II", wd, pos + 2 + 33 * 8)      # FibRgFcLcb97.fcClx
        table = "1Table" if flags & 0x0200 else "0Table"
        if not ole.exists(table):
            return None
        clx = ole.openstream(table).read()[fc_clx:fc_clx + lcb_clx]
    except Exception:  # noqa: BLE001 - a damaged document: the other checks report it
        return None
    at = 0
    while at + 3 <= len(clx) and clx[at] == 1:              # Prc: formatting, skipped
        cb, = struct.unpack_from("<h", clx, at + 1)
        if cb < 0:
            return None
        at += 3 + cb
    if at + 5 > len(clx) or clx[at] != 2:                   # Pcdt: the piece table
        return None
    lcb, = struct.unpack_from("<I", clx, at + 1)
    plc = clx[at + 5:at + 5 + lcb]
    n = (len(plc) - 4) // 12
    if n <= 0:
        return None
    cps = struct.unpack_from(f"<{n + 1}I", plc, 0)
    out, total = [], 0
    for i in range(n):
        fc, = struct.unpack_from("<I", plc, 4 * (n + 1) + 8 * i + 2)
        chars = max(0, min(cps[i + 1] - cps[i], MAX_TEXT - total))
        if fc & 0x40000000:                                 # 8-bit text, at fc / 2
            start = (fc & 0x3FFFFFFF) // 2
            out.append(wd[start:start + chars].decode("cp1252", "replace"))
        else:                                               # UTF-16
            start = fc & 0x3FFFFFFF
            out.append(wd[start:start + 2 * chars].decode("utf-16-le", "replace"))
        total += chars
        if total >= MAX_TEXT:
            break
    return "".join(out)


def text_fields(text: str) -> list[Field]:
    """Fields in Word 97-2003 text: 0x13 begins one, 0x14 ends its instruction, 0x15 ends it."""
    r = Reader()
    for m in re.finditer(r"[\x13\x14\x15]|[^\x13\x14\x15]+", text):
        c = m.group(0)
        if c == "\x13":
            r.begin()
        elif c == "\x14":
            r.separate()
        elif c == "\x15":
            r.end()
        else:
            r.text(c)
    return r.fields


def doc_findings(data: bytes) -> list[Finding]:
    if olefile is None:
        return []
    try:
        ole = olefile.OleFileIO(data)
        if not ole.exists("WordDocument"):
            return []
    except Exception:  # noqa: BLE001
        return []
    text = doc_text(ole)
    return rate(text_fields(text)) if text and "\x13" in text else []


# ---------------------------------------------------------------- RTF

_RTF = re.compile(rb"\\([a-zA-Z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-fA-F]{2})|\\([^a-zA-Z])|([{}])|([^\\{}\r\n]+)|[\r\n]+")
# Destinations whose text is not part of a field's instruction or result, even inside one.
_SKIPPED = {b"pict", b"object", b"objdata", b"objclass", b"shppict", b"nonshppict", b"sp", b"sn", b"sv", b"fonttbl",
            b"colortbl", b"stylesheet", b"info", b"themedata", b"datastore", b"datafield", b"fldtype", b"listtext",
            b"pntext", b"footnote", b"annotation", b"atnid", b"atnauthor", b"xe", b"tc", b"header", b"footer"}
INST, RSLT, SKIP, STAR = 1, 2, 3, 4


def rtf_fields(data: bytes) -> list[Field]:
    """The fields of an RTF document. Control words are read whatever their case, and text broken
    up by groups and control words ({\\rtlch\\fcs1 DD}{E ...}) is read as one. Only the groups of
    fields are read: from each \\field to the end of its group."""
    fields: list[Field] = []
    pos = 0
    while len(fields) < MAX_FIELDS:
        m = _FIELD.search(data, pos)
        if m is None:
            break
        at = m.start()
        while at > 0 and data[at - 1] == 0x5C:
            at -= 1
        if (m.start() - at) % 2:                        # \\\\field: a backslash, then text
            pos = m.end()
            continue
        pos = max(_rtf_group(data, m.start(), fields), m.end())
    return fields


_FIELD = re.compile(rb"\\field(?![a-zA-Z])", re.I)


def _rtf_group(data: bytes, pos: int, fields: list) -> int:
    """Read the group a \\field control word at pos stands in, up to the brace that ends it; return
    where it ends."""
    groups: list[list] = [[None, 0, 1]]         # for each group: its field, destination, \\uc count
    deep = 0                                    # groups past MAX_GROUPS, not followed
    skip = 0                                    # characters still to skip after \\u (the fallback)
    while pos < len(data):
        for m in _RTF.finditer(data, pos):
            pos = m.end()
            word, arg, hexchar, symbol, brace, text = m.groups()
            if brace is not None:
                if brace == b"{":
                    if len(groups) < MAX_GROUPS:
                        groups.append(list(groups[-1]))
                    else:
                        deep += 1
                elif deep:
                    deep -= 1
                elif len(groups) > 1:
                    groups.pop()
                else:
                    return pos                  # the end of the field's group
                continue
            state = groups[-1]
            if word is not None:
                w = word.lower()
                if w == b"bin":                         # raw bytes, whatever they hold
                    pos += max(0, int(arg or 0))
                    break
                if w == b"field":                       # also in text skipped here: a shape's, a footnote's
                    if len(fields) < MAX_FIELDS:
                        f = Field()
                        if state[1] == INST and state[0] is not None:
                            state[0].parts.append(f)
                        fields.append(f)
                        state[0], state[1] = f, 0
                elif state[1] == STAR:                  # {\*\destination ...}
                    state[1] = INST if w == b"fldinst" else SKIP
                elif w == b"fldinst":
                    state[1] = INST if state[1] == 0 else SKIP
                elif w == b"fldrslt":
                    state[1] = RSLT if state[1] == 0 else SKIP
                elif w == b"flddirty":
                    if state[0] is not None:
                        state[0].dirty = True
                elif w == b"uc":
                    state[2] = max(0, int(arg or 1))
                elif w == b"u" and arg is not None:
                    _emit(state, chr(int(arg) % 65536))
                    skip = state[2]
                    continue
                elif w in _SKIPPED:
                    state[1] = SKIP
                elif w in (b"tab", b"par", b"line", b"cell", b"row", b"emspace", b"enspace"):
                    _emit(state, " ")
                skip = 0
                continue
            if symbol is not None:
                if symbol == b"*":
                    if state[1] in (0, INST, RSLT):
                        state[1] = STAR
                elif symbol in (b"\\", b"{", b"}", b"~"):
                    skip = skip - 1 if skip else _emit(state, " " if symbol == b"~" else symbol.decode())
                continue
            if hexchar is not None:
                skip = skip - 1 if skip else _emit(state, bytes([int(hexchar, 16)]).decode("cp1252", "replace"))
                continue
            if text:
                if skip:
                    n = min(skip, len(text))
                    text, skip = text[n:], skip - n
                if text:
                    _emit(state, text.decode("cp1252", "replace"))
        else:
            break
    return pos


def _emit(state: list, text: str) -> int:
    f, dest = state[0], state[1]
    if f is not None:
        if dest == INST:
            f.add_instruction(text)
        elif dest == RSLT:
            f.add_result(text)
    return 0


def rtf_findings(data: bytes) -> list[Finding]:
    return rate(rtf_fields(data))


# ---------------------------------------------------------------- what a field does

def _clean(text: str) -> str:
    return " ".join("".join(c if c >= " " and c != "\x7f" else " " for c in text).split())[:MAX_SHOWN]


def rate(fields: list[Field], updates_on_open: bool = False) -> list[Finding]:
    """Findings for the DDE fields among fields."""
    out, budget = [], Budget()
    for f in fields:
        instruction = f.instruction(0, budget)
        m = _TYPE.match(instruction)
        kind = m.group(1).upper() if m else ""
        if kind not in ("DDE", "DDEAUTO"):
            continue
        args = []
        for w in arguments(instruction)[1:]:
            if _SWITCH.match(w):
                break
            args.append(w)
        service, topic = (args + ["", ""])[:2]
        detail = f"{kind} field{' (built from other fields)' if f.built() else ''}: {_clean(f'{service} {topic}')}"
        base = re.split(r"[\\/]", service.strip().strip("\"'"))[-1].strip().lower()
        name = base.split()[0] if base else ""
        if _INTERPRETER.search(service) or _INTERPRETER.search(topic):
            out.append(Finding("document", RUNS_COMMAND, 5, detail, group=GROUP))
        elif name in OFFICE_SERVICES and not _PROGRAM_PATH.search(service):
            out.append(Finding("document", OFFICE_LINK, 1, detail, group=GROUP))
        elif kind == "DDEAUTO" or f.dirty or updates_on_open:
            out.append(Finding("document", STARTS_PROGRAM, 4, f"{detail} (as the document opens)", group=GROUP))
        else:
            out.append(Finding("document", STARTS_PROGRAM, 3, f"{detail} (when its fields are updated)", group=GROUP))
    if budget.spent or len(fields) >= MAX_FIELDS:
        out.append(Finding("document", TOO_COMPLEX, 3, "fields nested too deep, too long or too many to "
                           "evaluate them all; a command could be hidden in them", group=GROUP))
    seen: set = set()
    return [f for f in out if not ((f.title, f.detail) in seen or seen.add((f.title, f.detail)))]
