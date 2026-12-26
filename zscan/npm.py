"""The files that npm finds in a package, which is a tar archive.

Its reader (the package "tar", also called node-tar) goes by rules that no other program has, so an archive can hold
files that only npm finds:

- It refuses a header if there is no name in it, if something that isn't a link has a link's target, if the checksum
  runs into the next field, or if one of the numbers is too large. It looks for the next header right behind it then.
- The pax headers in front of a file add up, also behind a damaged header, and a line in one that makes no sense
  doesn't end it. A size there can be anything that JavaScript takes for a number, like "0x200".
- Up to version 7.5.15 this size counted for the next header of any kind, also for one that only gives a long name
  (CVE-2026-53655).
- Up to version 6 the size for all files counted more than the one for the next file.
- One block of zeros doesn't end the archive, but only two of them.
"""
from __future__ import annotations

import re
from typing import Callable

BLOCK = 512
ZEROS = bytes(BLOCK)
MAX_META = 1 << 20                      # it doesn't read longer names and pax headers
OLD, UNFIXED, NEW = range(3)            # version 6 and older ones, 7 up to 7.5.15, and later ones
NUMBERS = (("mode", 100, 108), ("uid", 108, 116), ("gid", 116, 124), ("size", 124, 136), ("mtime", 136, 148),
           ("devmaj", 329, 337), ("devmin", 337, 345), ("atime", 476, 488), ("ctime", 488, 500))
KEYS = {"path", "linkpath", *(key for key, _, _ in NUMBERS)}

_OCTAL = re.compile(rb"\s*([+-]?[0-7]+)")
_LINE = re.compile(r"\s*0*([1-9]\d{0,7})(?!\d)", re.A)
_JAVASCRIPTS = re.compile(r"[+-]?(?:(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|Infinity)|"
                          r"0[xX][\da-fA-F]+|0[oO][0-7]+|0[bB][01]+", re.A)


def files(data: bytes, spend: Callable[[int], bool]) -> tuple[list[tuple[str, int, int, tuple]], list[tuple]]:
    """Each file that one of its versions finds: its name, where its contents are, and how long they should be. It knows
    nothing of files with holes. And each link: its name, its target, and whether it is a hard link. `spend` counts the
    work, and says when it is too much."""
    found, links, differ = _read(data, NEW, spend)
    for version in (UNFIXED, OLD) if differ else ():
        more = _read(data, version, spend)
        found, links = found + more[0], links + more[1]
    return found, links


def _read(data: bytes, version: int, spend: Callable[[int], bool]) -> tuple[list, list, bool]:
    """The files and links that this version finds, and whether others may find more, as they read pax headers
    differently."""
    found, links, differ, own, every, at, zeros = [], [], False, {}, {}, 0, False
    while at + BLOCK <= len(data) and spend(1000):
        block = data[at:at + BLOCK]
        at += BLOCK
        if block == ZEROS:
            if zeros:
                break
            zeros = True
            continue
        zeros = False
        kind, link, more = block[156:157], block[157] != 0, block[156] in b"LKNxXg"
        told = (own, every) if version != NEW or kind in b"\x0001234567D" else ({}, {})      # what counts for it
        try:
            total = _number(block[148:160])
            for key, start, end in NUMBERS[:5 if block[257:265] != b"ustar\x0000" else 7 if block[475] else 9]:
                if block[start] & 0x80:
                    if version != OLD and (key in told[0] or key in told[1]):
                        differ = True
                    else:
                        _number(block[start:end])
        except ValueError:
            continue
        name, path = _text(block[:100]), told[0].get("path")
        folder = kind == b"5" or kind in b"\x000" and (name if path is None else path).endswith("/")
        if block[257:265] == b"ustar\x0000" and (block[345] or block[475]):
            name = f"{_text(block[345:500 if block[475] else 475])}/{name}"
        name = name if path is None else path
        differ = differ or link and kind in b"xg"
        if total != sum(block) - sum(block[148:156]) + 256 or not name or \
                link != (kind in b"12") and (version == OLD or kind not in b"xg"):
            continue
        sizes = [part.get("size") for part in told][::-1 if version == OLD else 1]
        size = next((n for n in sizes if n is not None), None)
        size = _number(block[124:136]) or 0 if size is None else size
        size = 0 if folder else min(max(size, 0), len(data))
        if more:
            meant = next((n for n in (every.get("size"), own.get("size")) if n is not None), size)
            if meant <= 0:
                continue
            if meant <= MAX_META:
                body = data[at:at + int(size)]
                if not spend(16 * len(body)):
                    break
                if kind in b"KLN":
                    own["linkpath" if kind == b"K" else "path"] = _text(body)
                else:
                    lines = _pax(body, version)
                    differ = differ or b"size=" in body or not lines.get("path", True)
                    (every if kind == b"g" else own).update(lines)
        else:
            if kind in b"\x0007" and not folder:
                found.append((name, at, int(size), ()))
            elif link:                  # it has a target, or the header would have been refused
                target = every.get("linkpath") or own.get("linkpath") or _text(block[157:257])
                if not spend(4 * len(name + target)):
                    break
                links.append((name, target, kind == b"1"))
            own = {}
        at += int(-(-size // BLOCK)) * BLOCK
    return found, links, differ


def _number(field: bytes) -> int | None:
    """ValueError if it refuses the header because of this one."""
    if not field[0] & 0x80:
        m = _OCTAL.match(field)
        return int(m[1], 8) if m else None
    n = int.from_bytes(field if field[0] == 0xff else field[1:], "big", signed=field[0] == 0xff)
    if field[0] not in (0x80, 0xff) or abs(n) >= 1 << 53:
        raise ValueError
    return n


def _text(raw: bytes) -> str:
    return raw.partition(b"\0")[0].decode("utf-8", "replace")


def _pax(body: bytes, version: int) -> dict:
    """What a pax header says, in lines like "14 path=a.txt"."""
    out: dict = {}
    for line in body.decode("utf-8", "replace").split("\n"):
        m = _LINE.match(line)
        if m and int(m[1]) == len(line.encode()) + 1:
            key, _, value = line[len(m[1]) + 1:].partition("=")
            if key == "size":
                number = _javascripts(value)
                if version != NEW or number is not None and number >= 0:
                    out[key] = None if version == OLD and not value.strip("0") else number or 0
            elif key in KEYS:
                out[key] = value.partition("\0")[0] or (None if version == OLD else "")
    return out


def _javascripts(text: str) -> float | None:
    """The number that JavaScript takes this for."""
    text = text.strip()
    if not text:
        return 0
    if not _JAVASCRIPTS.fullmatch(text):
        return None
    return int(text, 0) if text[:2].lower() in ("0x", "0o", "0b") else float(text)
