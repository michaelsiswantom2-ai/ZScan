"""Finds what stands behind, between or in something else, however the text is made.

A single pattern for it, such as <input[^>]*password, goes on to the end of the text from each "<input" that it finds.
A megabyte of nothing but "<input " has 150,000 of them, which takes hours. These functions go through a text once.
All of them take bytes as well as text.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import AnyStr

SHORT = 64          # characters: what is looked for in front of something else is shorter


def behind(first: re.Pattern[AnyStr], stops: AnyStr, second: re.Pattern[AnyStr], text: AnyStr
           ) -> Iterator[re.Match[AnyStr]]:
    """Each match of `second` with one of `first` in front of it, and none of the characters `stops` between them."""
    begin, done, there = 0, 0, False    # behind the last stop, up to where the text is known, and if `first` is in that
    for m in second.finditer(text):
        at = m.start()
        stop = max((text.rfind(mark, done, at) for mark in stops), default=-1)
        if stop >= 0:
            begin, there = stop + 1, False
        there = there or first.search(text, max(begin, done - SHORT), at) is not None
        done = at
        if there:
            yield m


def between(opening: re.Pattern[AnyStr], closing: re.Pattern[AnyStr], text: AnyStr
            ) -> Iterator[tuple[re.Match[AnyStr], AnyStr]]:
    """Each match of `opening`, and what is between it and the next one of `closing`."""
    at = 0
    while (m := opening.search(text, at)) and (end := closing.search(text, m.end())):
        yield m, text[m.end():end.start()]
        at = end.end()


def elements(names: str, text: AnyStr) -> Iterator[tuple[AnyStr, AnyStr]]:
    """The attributes and the contents of each element with one of these names ("a|b") in HTML or XML, with any prefix.
    One that is never closed has all that comes."""
    raw = isinstance(text, bytes)

    def pattern(source: str) -> re.Pattern:
        return re.compile(source.encode() if raw else source, re.I)
    opening, at = pattern(rf"<(?:[\w-]+:)?({names})(?![\w:-])"), 0
    while (m := opening.search(text, at)) and (at := text.find(b">" if raw else ">", m.end()) + 1):
        attributes = text[m.end():at - 1]
        if attributes.endswith(b"/" if raw else "/"):
            yield attributes[:-1], text[:0]
            continue
        name = m[1].decode() if raw else m[1]
        close = pattern(rf"</(?:[\w-]+:)?{name}\s*>").search(text, at)
        yield attributes, text[at:close.start() if close else None]
        if close is None:
            return
        at = close.end()
