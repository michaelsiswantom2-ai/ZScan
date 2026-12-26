"""Tags and attributes of XML that may be hostile, without a full parser.

Office reads its files' XML with a real parser, so the markup can be written in ways a quick pattern
misses: names under any namespace prefix, attributes in single quotes or with character references,
UTF-16. These helpers read those too, in time linear in the XML's size however broken it is ("<"
can't occur inside a tag, so nothing reads past the next one), and keep only the attributes asked
for: a small file can unpack to a tag with millions of them.
"""
from __future__ import annotations

import html
import re
from collections.abc import Container, Iterator

_NAME = r"[^\s<>/=:\"']+"
_VALUE = r"\s*=\s*(?:\"([^\"<]*)\"|'([^'<]*)')"
_ATTR = re.compile(rf"(?:({_NAME}):)?({_NAME}){_VALUE}\s*")
_XMLNS = re.compile(rf"\bxmlns:({_NAME}){_VALUE}")
_SPACE = re.compile(r"\s*")
_SECTION = re.compile(r"<(?:!--|!\[CDATA\[|\?)")
_SECTION_ENDS = {"<!--": "-->", "<![CDATA[": "]]>", "<?": "?>"}
_LONG = re.compile(r"&#0*([0-9]{8})[0-9]*")
_BEGINNING = re.compile(r"[\s\ufeff]*(<\?|<!--|<!DOCTYPE|)")
_IN_DTD = re.compile(r"<!--|<\?|[<>\"']")
_ROOT = re.compile(rf"<(?:{_NAME}:)?({_NAME})(?=[\s/>])")
IS_XML = re.compile(rb"[\s\0\xef\xbb\xbf\xff\xfe]*<")             # how the bytes of XML start, in UTF-8 or UTF-16


class _Any:
    def __contains__(self, _prefix: object) -> bool:
        return True


ANY = _Any()        # every prefix


def unescape(text: str) -> str:
    """The text with its character references decoded. Unlike html.unescape, it doesn't fail on a number with more than
    4,300 digits, which Python refuses to read; browsers and XML parsers ignore the zeros in front."""
    return html.unescape(_LONG.sub(r"&#\1", text))


def start(names: str) -> str:
    """The source of a pattern for the start of a tag of the elements named, up to its attributes.
    Its groups are the closing slash, the prefix and the name."""
    return rf"<(/?)(?:({_NAME}):)?({names})(?=[\s/>])"


def read(xml: str, pos: int, wanted: Container[str], prefixes: Container[str] = ()) -> tuple[dict[str, str], bool, int]:
    """The attributes of the tag whose name ends at pos: those wanted, by lower-case name, with
    references in their values decoded; then whether the element is empty, and where the tag ends.
    An attribute counts when it has no prefix or one of the prefixes given, and one with a prefix
    comes first. (Any other prefix is another namespace's, which Office ignores: its attributes
    can't stand in for the real ones.)"""
    plain, named = {}, {}
    pos = _SPACE.match(xml, pos).end()
    while (m := _ATTR.match(xml, pos)) is not None:
        pos = m.end()
        prefix, name = m.group(1), m.group(2).lower()
        if name in wanted and (prefix is None or prefix in prefixes):
            value = m.group(3) if m.group(3) is not None else m.group(4)
            (plain if prefix is None else named).setdefault(name, unescape(value))
    empty = xml.startswith("/>", pos)
    return {**plain, **named}, empty, pos + (2 if empty else xml.startswith(">", pos))


class Tags:
    """Finds the tags that open some elements (named by a pattern) and reads some attributes."""

    def __init__(self, names: str, *wanted: str, flags: int = 0) -> None:
        self.start = re.compile(start(names), flags)
        self.wanted = frozenset(wanted)

    def find(self, xml: str, prefixes: Container[str] = ()) -> Iterator[dict[str, str]]:
        for m in self.start.finditer(xml):
            if not m.group(1):
                yield read(xml, m.end(), self.wanted, prefixes)[0]


def text(xml: str, pos: int, limit: int) -> tuple[str, int]:
    """An element's text from pos to the next tag, and where that is: references decoded, CDATA sections
    as they are, comments left out. Characters past the limit, about, are not kept."""
    out, size = [], 0
    while True:
        end = xml.find("<", pos)
        end = len(xml) if end < 0 else end
        out.append(unescape(xml[pos:min(end, pos + max(0, limit - size))]))
        size += end - pos
        section = xml.startswith("<![CDATA[", end)
        if not section and not xml.startswith("<!--", end):
            return "".join(out), end
        start = end + (9 if section else 4)
        end = xml.find("]]>" if section else "-->", start)
        if end < 0:                                 # never closed: no program reads on
            return "".join(out), len(xml)
        if section:
            out.append(xml[start:min(end, start + max(0, limit - size))])
            size += end - start
        pos = end + 3


def without_sections(xml: str, keep_text: bool = False) -> str:
    """The XML without its comments, CDATA sections and processing instructions: what looks like a tag
    in one is none. The text of CDATA sections can be kept, written as ordinary text."""
    out, pos = [], 0
    while m := _SECTION.search(xml, pos):
        out.append(xml[pos:m.start()])
        end = _SECTION_ENDS[m.group(0)]
        pos = xml.find(end, m.end())
        if pos < 0:                                 # never closed: no program reads on
            return "".join(out)
        if keep_text and end == "]]>":
            out.append(html.escape(xml[m.end():pos], quote=False))
        pos += len(end)
    out.append(xml[pos:])
    return "".join(out)


def _behind(xml: str, mark: str, pos: int) -> int:
    """The place behind the next one of these marks, or the end if there is none."""
    at = xml.find(mark, pos)
    return at + len(mark) if at >= 0 else len(xml)


def front(xml: str) -> int:
    """Where the root element begins: behind the XML declaration, comments and the document type."""
    pos = 0
    while (m := _BEGINNING.match(xml, pos)).group(1):
        pos = m.end()
        if m.group(1) in _SECTION_ENDS:
            pos = _behind(xml, _SECTION_ENDS[m.group(1)], pos)
            continue
        level = 1                                   # a document type can have declarations and comments in it
        while level and (m := _IN_DTD.search(xml, pos)) is not None:
            mark, pos = m.group(0), m.end()
            if mark in ("<", ">"):
                level += 1 if mark == "<" else -1
            else:
                pos = _behind(xml, _SECTION_ENDS.get(mark, mark), pos)
        if level:
            return len(xml)
    return m.end()


def root(data: bytes) -> str:
    """The name of the root element in lower case, without its prefix, or "" if this isn't XML."""
    if not IS_XML.match(data):
        return ""
    for size in sorted({min(4096, len(data)), len(data)}):
        xml = decode(data[:size])
        pos = front(xml)
        m = _ROOT.match(xml, pos)
        if m or pos < len(xml) - 256:               # else it may only be cut off
            return m.group(1).lower() if m else ""
    return ""


def walk(xml: str, names: str, *wanted: str, limit: int = 1 << 16) -> Iterator[tuple[str, dict[str, str], str]]:
    """Each tag of the elements named (by a pattern), with any prefix and in any letter case: its name in lower
    case, with a slash in front if it ends the element, the attributes wanted, and the text up to the next tag."""
    xml, pos = without_sections(xml[front(xml):], keep_text=True), 0
    tags = re.compile(start(names), re.I)
    while (m := tags.search(xml, pos)) is not None:
        attributes, empty, pos = read(xml, m.end(), wanted, ANY)
        if not empty and xml[pos - 1] != ">":       # there is something else than attributes in it
            pos = xml.find(">", pos) + 1
            if not pos:
                return
            empty = xml[pos - 2] == "/"
        text = ""
        if not empty:
            end = xml.find("<", pos)
            end = len(xml) if end < 0 else end
            text, pos = unescape(xml[pos:min(end, pos + 8 * limit)])[:limit], end
        yield m.group(1) + m.group(3).lower(), attributes, text


def prefixes(xml: str, namespaces: Container[str]) -> Container[str]:
    """The prefixes the XML binds to one of the namespaces, or ANY when it declares none of them,
    as in a fragment."""
    found = {m.group(1) for m in _XMLNS.finditer(xml)
             if unescape(m.group(2) if m.group(2) is not None else m.group(3)) in namespaces}
    return found or ANY


def wide(xml: bytes) -> bool:
    """UTF-16 XML, which Office reads as well as UTF-8."""
    return xml[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(xml) > 1 and (xml[0] == 0 or xml[1] == 0))


def decode(xml: bytes) -> str:
    if xml[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return xml.decode("utf-16", "replace")
    if wide(xml):                                   # no byte order mark: "<" says which byte comes first
        return xml.decode("utf-16-be" if xml[0] == 0 else "utf-16-le", "replace")
    return xml.decode("utf-8", "replace")
