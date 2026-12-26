"""Searching and reading text that may be made to take long.

A pattern such as <input[^>]*password goes on to the end of the text from each "<input" that it finds. A megabyte of
nothing but "<input " has 150,000 of them, which takes hours. Here the text is gone through once.
"""
from __future__ import annotations

import re
import shlex
from typing import AnyStr

SHORT = 64                      # characters: what is looked for in front of something else is shorter
MAX_COMMAND = 32 << 10          # characters of a command line; Windows allows no more
_IN_STRING = re.compile(r"\\.|\"", re.S)


def behind(first: re.Pattern[AnyStr], stops: AnyStr, second: re.Pattern[AnyStr], text: AnyStr
           ) -> re.Match[AnyStr] | None:
    """The first match of `second` with one of `first` in front of it, and none of the characters `stops` between."""
    begin, done, there = 0, 0, False    # behind the last stop, up to where the text is known, and if `first` is in that
    for m in second.finditer(text):
        at = m.start()
        stop = max((text.rfind(mark, done, at) for mark in stops), default=-1)
        if stop >= 0:
            begin, there = stop + 1, False
        there = there or first.search(text, max(begin, done - SHORT), at) is not None
        done = at
        if there:
            return m
    return None


def quoted(text: str, at: int) -> tuple[str, int]:
    """What a string holds, as it is written, and the place behind it. `at` is behind its first double quote; a
    backslash makes the next character part of it. One that is never closed has all that comes."""
    begin = at
    while (m := _IN_STRING.search(text, at)) is not None:
        at = m.end()
        if m.group(0) == '"':
            return text[begin:m.start()], at
    return text[begin:], len(text)


def words(command: str, posix: bool = True) -> list[str]:
    """The words of a command line, taken apart as a shell does it, and just at the spaces from a quote on that is left
    open. Only of its beginning: shlex takes four times as long for a word twice as long."""
    command, out = command[:MAX_COMMAND], []
    reader = shlex.shlex(command, posix=posix)
    reader.whitespace_split, reader.commenters = True, ""
    try:
        for word in reader:
            out.append(word)
    except ValueError:
        out += command.split()[len(out):]
    return out
