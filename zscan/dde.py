"""DDE links that start programs: formulas in text files Excel opens, and in XML spreadsheets.

A formula can take its value from another program over Dynamic Data Exchange: =MT4|BID!EURUSD asks
the program MT4 for the item EURUSD of its topic BID. When that program isn't running, Excel offers
to start it, with the topic as its command line, so =cmd|'/c calc.exe'!A1 runs a command. The formula
needs no macro and not even a workbook: a CSV file will do ("CSV injection"; CSV files whose cells
started WMIC spread BazarBackdoor in 2022).

This module reads such links in files that aren't workbooks, and says what a link does. Links in
Excel's own formats are read in excel.py, Word's DDE fields in fields.py. Nothing is run:
- text files with a spreadsheet's name (.csv, .tsv, .slk, .xls ...), cell by cell as Excel reads them:
  a formula starts with =, +, - or @ (also in their full-width forms), text in quotes can hold line
  ends, null characters are skipped;
- SYLK files, whatever their name: the expressions in them;
- web pages named like a workbook, which Excel opens as one;
- XML: Excel 2003 spreadsheets, the sheets and names in an .xlsx, OpenDocument files (LibreOffice's
  =DDE("program";"topic";"item") and its lists of links).
"""
from __future__ import annotations

import functools
import html
import itertools
import re
from array import array
from bisect import bisect_left
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from . import xmltags
from .analysis import Finding
from .lnk import INTERPRETERS

GROUP = "dde"
RUNS_COMMAND = "Document runs a command through DDE"
STARTS_PROGRAM = "Document starts a program through DDE"
OFFICE_LINK = "Document has a DDE link to Office data"
OTHER_LINK = "Document has a DDE link to another program"
TOO_MANY = "Document has too many formulas to check them all"
# DDE services Office itself answers to: a link to a workbook or another document's data.
OFFICE_SERVICES = {"excel", "winword", "msaccess", "powerpnt", "powerpoint", "msproject", "visio", "outlook"}

# No real file comes near these two; one that reaches them is reported, since they could hide a command.
MAX_BARS = 2_000_000        # places in a text file where a formula could have a link
MAX_FORMULAS = 300_000      # formulas that could have a link, and more links in them, read in one file
MAX_FORMULA = 32 << 10      # characters of a formula (Excel takes 8,192)
MAX_SHOWN = 240             # characters of a command that are shown


class Link(NamedTuple):
    service: str            # the program
    topic: str              # what it is asked for, and its command line when it has to be started
    where: str = ""


class Budget:
    """How many formulas and links of one file are read."""

    def __init__(self) -> None:
        self.left = MAX_FORMULAS

    def take(self) -> bool:
        self.left -= 1
        return self.left >= 0


# ---------------------------------------------------------------- what a link does

_INTERPRETER = "|".join(INTERPRETERS)
# In a topic, an interpreter's name counts in a path, with its extension or in front of a switch: data has
# topics called "HH" and "CMD" too.
_RUN = re.compile(rf"(?:\\(?:{_INTERPRETER})(?:\.exe)?(?![\w.-])|(?<![\w.-])(?:{_INTERPRETER})(?:\.exe(?![\w.-])|(?=\s+[/-])))", re.I)
_SHORT = {name[:8] for name in INTERPRETERS}         # Excel reads no more than 8 characters of a program's name
_PROGRAM = r"\.(?:exe|com|bat|cmd|scr|pif|cpl|dll|ocx|hta|jse?|vb[se]|wsf|ps1|msi|lnk)(?![\w.])"
_NAMES_PROGRAM = re.compile(_PROGRAM, re.I)
# A topic that isn't data: a way out of the program's folder, a switch, or a program ("x.com" is a host's name).
_STARTS = re.compile(rf"\.\.[\\/]|^\s*[/-]\w{{1,20}}(?=[\s:]|$)|(?!\.com){_PROGRAM}", re.I)
_REMOTE = re.compile(r"^\s*(?:\w{1,20}://|\\\\)")
_NETDDE = re.compile(r"\\\\[^\\/]+\\[^\\/.]+")          # \\computer\program: a program running on another computer


def shown(text: str, limit: int = MAX_SHOWN) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in text[:4 * MAX_SHOWN]).split())[:limit]


def _rate(service: str, topic: str) -> tuple[str, int]:
    program = service.strip().strip("\"'").strip()
    name = re.split(r"[\\/:]", program)[-1].strip().lower()
    base = name.removesuffix(".exe")
    if base[:8] in _SHORT or _RUN.search(topic):
        return RUNS_COMMAND, 5
    if _STARTS.search(topic) or _NAMES_PROGRAM.search(name) or ("\\" in program and not _NETDDE.fullmatch(program)):
        return STARTS_PROGRAM, 4
    if base in OFFICE_SERVICES or base == "soffice":
        return OFFICE_LINK, 1
    return (STARTS_PROGRAM, 4) if _REMOTE.search(topic) else (OTHER_LINK, 1)


def rate(links: Iterable[Link]) -> list[Finding]:
    """What a document's DDE links do, each kind told once."""
    found: dict[tuple[str, int], dict[tuple[str, str], str]] = {}
    for link in links:
        if link.service.strip():
            found.setdefault(_rate(link.service, link.topic), {}).setdefault((link.service, link.topic), link.where)
    out = []
    for (title, severity), same in found.items():
        first = [(f"{where}: " if where else "") + shown(f"{service} {topic}", MAX_SHOWN // min(3, len(same)))
                 for (service, topic), where in list(same.items())[:3]]
        more = f" and {len(same) - 3} more" if len(same) > 3 else ""
        out.append(Finding("document", title, severity, "; ".join(first) + more, group=GROUP))
    return out


# ---------------------------------------------------------------- formulas

_TEXT = r'"[^"]*"(?:\s*(?:&\s*)?"[^"]*"){0,999}'            # "text", also in parts: "te"&"xt"
_IN_QUOTES = r"'([^']{0,8192}(?:''[^']{0,8192}){0,4096})'"
_TOPIC = rf"(?:{_IN_QUOTES}|([^\s!|'\"(),;&<>=*^+]{{1,255}}))\s*!"
_CALL = r"(?<![\w.$\\]D)(?<![\w.$\\]d)[Dd][Ee]\s*\("         # behind a D
# Text, which may hold anything; program|topic! from the bar on; and a call of DDE. (Each starts with a plain
# character, which lets Python skip quickly to the next one.)
_TOKEN = re.compile(rf'"[^"]*"(?:[^"|Dd]*"[^"]*"){{0,999}}|\|\s*{_TOPIC}|D{_CALL}\s*({_TEXT})\s*[;,]\s*({_TEXT})|d{_CALL}\s*({_TEXT})\s*[;,]\s*({_TEXT})')
# A program's name, read backwards from the bar: in single quotes, or a word that may be a path.
_NAME_BACK = re.compile(r"'([^']{1,255})'|((?:[\w.$\\]{0,254}\\:[A-Za-z](?![\w.$\\])|[\w.$\\]{1,255}))")
_JOINED = re.compile(r'"\s*&\s*"')


def references(formula: str, budget: Budget, where: str = "") -> Iterator[Link]:
    """The DDE links in a formula: the program and the topic of program|topic!item, as Excel writes them,
    and of DDE("program";"topic";"item"), as LibreOffice and OpenOffice do."""
    if not budget.take():
        return
    done = 0
    for i, m in enumerate(_TOKEN.finditer(formula)):
        if i and not budget.take():
            return
        if formula[m.start()] == "|":
            name = _NAME_BACK.match(formula[done:m.start()].rstrip()[:-258:-1])
            word = name and (name.group(1) or name.group(2))[::-1]
            if word and (name.group(1) or not word[0].isdigit()):
                yield Link(word, m.group(2) if m.group(1) is None else m.group(1).replace("''", "'"), where)
        elif formula[m.start()] != '"':
            yield Link(*(_JOINED.sub("", s)[1:-1].replace('""', '"') for s in m.groups()[2:] if s is not None), where)
        done = m.end()


# ---------------------------------------------------------------- text files

_NAME = re.compile(r"\.(?:csv|slk|sylk|dif|(tsv|tab)|(xl[stamwc]))[. ]*$", re.I)
# How a formula starts. Excel for Chinese, Japanese and Korean takes the full-width signs as well.
_WIDE = "\uff1d\uff0b\uff0d\uff20"
_SIGN = "(?:[=+@" + _WIDE + "-]|" + "|".join(sorted({re.escape(c.encode(e).decode("latin-1")) for c in _WIDE
                                                      for e in ("utf-8", "cp932", "gbk", "cp949", "cp950")})) + ")"
_SIGNED = re.compile(rf" *{_SIGN}")
# Where a formula could have a link: the bar of program|topic!, or a call. ("" is \0\0 here, see below, and
# a quote may stand anywhere.)
_BAR = re.compile(rf"\|(?<=[\w.$\\'\"\0\s]\|)(?=[\s\"]*(?:{_IN_QUOTES}|[^\s!|'(),;&<>=*^+]{{1,255}})[\s\"]*!)|"
                  rf"D{_CALL}(?=\s*[\"\0])|d{_CALL}(?=\s*[\"\0])")
_OWN_SEPARATOR = re.compile(r'"?sep=([^"\n\0])"?\n', re.I)


def _decode(data: bytes) -> tuple[str, bool]:
    """A text file's characters, one to a byte unless it is in UTF-16, and whether it is. Excel skips null
    characters. Line ends become \\n."""
    if wide := data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace").replace("\0", "")
    else:
        text = data.replace(b"\0", b"").removeprefix(b"\xef\xbb\xbf").decode("latin-1")
    return text.replace("\r\n", "\n").replace("\r", "\n"), wide


def _readable(text: str) -> str:
    try:
        return text.encode("latin-1").decode("utf-8")
    except UnicodeError:                            # in UTF-16, or in one of the older character sets
        return text


@functools.lru_cache(maxsize=8)
def _patterns(separator: str) -> tuple:
    """For text whose cells end at the separator or at a line's end: a run of cells; one cell; and the start
    of a cell that is a formula, outside quotes.

    A cell that starts with a quote runs to the next one, over separators and line ends, and what follows
    that belongs to it too; a quote elsewhere is text. A quote in quotes, written twice, is \\0\\0 here."""
    s = re.escape(separator)
    return (re.compile(rf'(?:[^"]*[{s}\n]|\0*"[^"]*"[^{s}\n]*[{s}\n]|(?!\0*")[^{s}\n]*[{s}\n]){{1,9999}}'),
            re.compile(rf'(\0*)"([^"]*)(?:"([^{s}\n]*))?|[^{s}\n]*'),
            re.compile(rf"(?:^|[{s}\n])((?:\0\0)? *{_SIGN})"))


def _formulas(text: str, separator: str, bars: array) -> Iterator[tuple[int, int, str]]:
    """The cells of a text file that are formulas with a bar in them: from where to where they go, and the
    formula."""
    cells, cell, signed = _patterns(separator)
    pos = done = i = 0
    while (i := bisect_left(bars, pos, i)) < len(bars):
        bar = bars[i]
        # Up to the cell with the bar: the last end of a cell before it, unless that is in quotes.
        while (last := max(text.rfind(separator, pos, bar), text.rfind("\n", pos, bar))) >= 0:
            if text.find('"', pos, last) < 0:
                pos = last + 1
                break
            if (m := cells.match(text, pos, last + 1)) is None:
                break
            pos = m.end()
        m = cell.match(text, pos)
        nulls, quoted, rest = m.groups()
        start, pos = pos, max(m.end(), bar + 1)
        if quoted is not None:
            whole = quoted.replace("\0\0", '"') + (rest or "")
            if not nulls and _SIGNED.match(whole):
                yield start, pos, whole
            continue
        if signed.match(text, start - 1 if start else 0):
            yield start, pos, m.group(0)
        if bar >= done:
            # A formula with the separator in it goes on in the next cell: Excel may be set to another one.
            first, done = max(0, bar - MAX_FORMULA), min(len(text), bar + MAX_FORMULA)
            first = max(first, text.rfind("\n", first, start))
            if (end := text.find("\n", bar, done)) >= 0:
                done = end
            if m := signed.search(text, first, bar):
                yield m.start(1), done, text[m.start(1):done]


def _text_links(text: str, tabs: bool, budget: Budget) -> Iterator[Link]:
    """The links in a text file's formulas. Which character ends a cell depends on the Windows settings of
    whoever opens it, so the file is read both ways."""
    text = text.replace('""', "\0\0")
    bars = array("Q", (m.start() for m in itertools.islice(_BAR.finditer(text), MAX_BARS)))
    if not bars:
        return
    separators = [",", ";"] if "," in text or ";" in text else [","]
    first = text[:text.find("\n") + 1] or text
    if tabs or ("\t" in first and "," not in first and ";" not in first):
        separators.append("\t")
    if (m := _OWN_SEPARATOR.match(first)) and m.group(1) not in separators:
        separators.append(m.group(1))
    seen = set()
    for separator in separators:
        line, last = 1, 0
        for start, end, formula in _formulas(text, separator, bars):
            if (start, end) in seen:
                continue
            seen.add((start, end))
            if start > last:
                line, last = line + text.count("\n", last, start), start
            yield from references(formula.replace("\0", '"'), budget, f"line {line}")
            if budget.left < 0:
                return
    if len(bars) == MAX_BARS:
        budget.left = -1


# ---------------------------------------------------------------- SYLK

_EXPRESSION = re.compile(r";E(?=[^;\n]*(?:\||\x1b|[Dd][Dd][Ee]))([^;\n]*)")
_ESCAPE = re.compile(r"\x1b([ -/])([0-?])")
_ESCAPED_END = re.compile(r"\x1b([ -/]);")


def is_sylk(data: bytes) -> bool:
    return data[:64].replace(b"\0", b"").startswith(b"ID;")


def _escaped(m: re.Match) -> str:
    return chr((ord(m.group(1)) & 15) << 4 | ord(m.group(2)) & 15)


def sylk_text(data: bytes) -> str:
    """The records of a SYLK file (a text format for sheets that Excel still opens), with "\0" for each
    semicolon in a field's text, where it is written twice."""
    text, _ = _decode(data)
    # A character can also be an escape of three, the last of them a semicolon (100,000 are read).
    text = _ESCAPED_END.sub(lambda m: "\0" if m.group(1) == "#" else chr((ord(m.group(1)) & 15) << 4 | 0x0B), text, 100_000)
    return text.replace(";;", "\0")


def sylk_field(text: str) -> str:
    """What a field of a record says."""
    return _ESCAPE.sub(_escaped, text[:MAX_FORMULA]).replace("\0", ";")


def _sylk_links(data: bytes, budget: Budget) -> Iterator[Link]:
    text = sylk_text(data)
    line, last = 1, 0
    for m in _EXPRESSION.finditer(text):
        line, last = line + text.count("\n", last, m.start()), m.start()
        yield from references(sylk_field(m.group(1)), budget, f"line {line}")
        if budget.left < 0:
            return


# ---------------------------------------------------------------- web pages and XML

# Where text that can have character references in it could have a link: at a bar or a call, or at the
# reference for a character of either.
_HINT = (r"\|\s*(?:'|&(?:#|apos)|[^\s!|'\"(),;&<>=*^+]{1,255}\s*(?:!|&#))|[Dd][Dd][Ee]\s*\(|"
         r"&#(?:0*(?:68|69|100|101|124)|[xX]0*(?:4[45]|6[45]|7[cC]));")
_HINTED = re.compile(_HINT)
_INLINE = r"<(?!/?(?:[Tt][DdHhRr]|[Tt][Aa][Bb][Ll][Ee]|[Bb][Rr]|[Pp]|[Dd][Ii][Vv])[\s/>])[^<>]*>"      # goes on in the same cell
_CELL = re.compile(rf">\s*((?:{_SIGN}|&#)[^<]*(?:{_INLINE}[^<]*){{0,9999}})")
_FMLA = re.compile(r"""[Ff][Mm][Ll][Aa]\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_TAG = re.compile(r"<[^<>]*>")


def _page_links(text: str, budget: Budget) -> Iterator[Link]:
    """Excel makes a workbook of a web page, with the formulas in its tables' cells and x:fmla attributes."""
    if "<" not in text or not ("|" in text or "&#" in text or _HINTED.search(text)):
        return
    for m in itertools.chain(_FMLA.finditer(text), _CELL.finditer(text)):
        formula = _TAG.sub("", m.group(m.lastindex or 1)[:MAX_FORMULA])
        if _HINTED.search(formula) and _SIGNED.match(formula := html.unescape(formula).lstrip()):
            yield from references(formula, budget)
            if budget.left < 0:
                return


_NAMESPACES = ("http://schemas.openxmlformats.org/spreadsheetml/2006/main", "http://purl.oclc.org/ooxml/spreadsheetml/main",
               "urn:schemas-microsoft-com:office:spreadsheet", "urn:schemas-microsoft-com:office:excel",
               "urn:oasis:names:tc:opendocument:xmlns:")
_PATHS = r"(Path)(?=[\s>])[^<>]*>(?=[^<]*(?:\||&#|<!))"          # of a link, in Excel 2003 XML
_ELEMENT = re.compile(rf"<(?:!\[CDATA\[|!--|(?:[^\s<>/=:\"']+:)?(?:{_PATHS}|(?:f|definedName)(?=[\s>])[^<>]*>(?=[^<]*(?:{_HINT}|<!))))")
_FORMULA = re.compile(r"""ormula(?<=[Ff]ormula)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')""")
_REFERS_TO = re.compile(r"""RefersTo\s*=\s*(?:"([^"<]*)"|'([^'<]*)')""")
_SOURCE = xmltags.Tags("dde-source|dde-connection-decl", "dde-application", "dde-topic")


def _xml_links(xml: str, budget: Budget) -> Iterator[Link]:
    """The links in spreadsheets kept as XML, and in the XML parts of .xlsx and OpenDocument files."""
    if not any(name in xml for name in _NAMESPACES) and not any(name in html.unescape(xml[:4096]) for name in _NAMESPACES):
        return
    if "dde-" in xml:
        for attrs in _SOURCE.find(xml, xmltags.ANY):                # OpenDocument's lists of links
            if not budget.take():
                return
            yield Link(attrs.get("dde-application", ""), attrs.get("dde-topic", ""))
    sections = "<![CDATA[" in xml or "<!--" in xml
    if not sections and "<Path" not in xml and ":Path" not in xml and not _HINTED.search(xml):
        return
    for m in itertools.chain(_FORMULA.finditer(xml), _REFERS_TO.finditer(xml)):
        if _HINTED.search(formula := m.group(m.lastindex)):
            yield from references(html.unescape(formula[:MAX_FORMULA]), budget)
            if budget.left < 0:
                return
    pos = 0
    while budget.left >= 0 and (m := _ELEMENT.search(xml, pos)):
        pos = m.end()
        if m.group(0) in ("<!--", "<![CDATA["):                     # a comment, or text outside the elements read
            pos = xml.find("-->" if m.group(0) == "<!--" else "]]>", pos) + 3
            if pos < 3:
                return
            continue
        text, pos = xmltags.text(xml, pos, MAX_FORMULA)
        if m.group(1) is None:
            if _HINTED.search(text):
                yield from references(text, budget)
        elif "|" in text and budget.take():
            service, _, topic = text.partition("|")
            yield Link(service.strip(), topic.strip())


# ---------------------------------------------------------------- a file

def _all_links(path: str, data: bytes, budget: Budget) -> Iterator[Link]:
    if is_sylk(data):
        yield from _sylk_links(data, budget)
    if xmltags.IS_XML.match(data):
        yield from _xml_links(xmltags.decode(data), budget)
    if (m := _NAME.search(path)) is not None:
        text, wide = _decode(data)
        tabs, book = m.group(1) is not None, m.group(2) is not None
        yield from _text_links(text, tabs or book or wide, budget)
        if book:
            yield from _page_links(text, budget)


def links(path: str, data: bytes, budget: Budget | None = None) -> Iterator[Link]:
    """The DDE links in the formulas of a file that is no workbook of Excel's own (those are zip or OLE
    files, see excel.py), each once."""
    seen = set()
    for link in _all_links(path, data, budget or Budget()):
        if link[:2] not in seen:
            seen.add(link[:2])
            yield Link(_readable(link.service), _readable(link.topic), link.where)


def findings(path: str, data: bytes) -> list[Finding]:
    budget = Budget()
    out = rate(links(path, data, budget))
    if budget.left < 0:
        out.append(Finding("document", TOO_MANY, 3, "a command could be hidden in the rest", group=GROUP))
    return out
