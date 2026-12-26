"""The files that Python finds in a tar archive. pip unpacks packages with Python's module tarfile.

This reader stops at the first block that is no header for it. But it goes by rules that no other program has, so an
archive can hold files that only Python finds:

- If several headers say more about the next file, the first of them counts, and not the last one.
- It reads a pax header up to the end of the block, whatever its size is.
- It takes a file for a folder, and what is in it for more entries, if the name in its own header ends with a slash,
  although a header in front of it gives another name (CVE-2025-13462, mended in 2026).
- It takes numbers with underscores in them. Until 2025 a size less than zero led it back to an earlier place
  (CVE-2025-8194).
- If a pax header gives the size of a file, the next header isn't always looked for behind the contents. Where it is
  looked for depends on the version.
"""
from __future__ import annotations

import re
from typing import Callable, NamedTuple

BLOCK = 512
MAX_META = 1 << 20                      # what is read of a pax header,
MAX_NAME = 64 << 10                     # and of a name
MAX_PARTS = 10000                       # of a file with holes
COPY = 16 << 10                         # it copies files in pieces of this size
OLD, MENDED, NEW = range(3)             # as it was in 2024, with the slash's bug mended, and the one of the map as well
MORE, EMPTY = (b"L", b"K", b"x", b"X", b"g"), (b"1", b"2", b"3", b"4", b"5", b"6")
NUMBERS = ((148, 156), (100, 108), (108, 116), (116, 124), (136, 148), (329, 337), (337, 345), (124, 136))
NAMES, SIZES = (b"path", b"GNU.sparse.name"), (b"size", b"GNU.sparse.size", b"GNU.sparse.realsize")
TARGET = b"linkpath"
KEYS = {*NAMES, *SIZES, TARGET, *(b"GNU.sparse." + key for key in (b"major", b"minor", b"map", b"offset", b"numbytes"))}

_RECORD = re.compile(rb"(\d+) ")
_ASCII = bytes(range(128))


class _More(NamedTuple):
    """A header that says more about the next file."""
    at: int
    kind: bytes
    says: dict                          # a pax header also repeats those in front of it that count for all files
    places: list[bytes]                 # what it says itself about the parts of a file with holes
    lengths: list[bytes]


def files(data: bytes, spend: Callable[[int], bool]) -> tuple[list[tuple[str, int, int, tuple]], list[tuple]]:
    """Each file that one of its versions finds: its name, where its contents are, how long they should be, and where
    they belong if it has holes, as (place, length). And each link: its name, its target, and whether it is a hard link.
    `spend` counts the work, and says when it is too much."""
    found, links, differ = _read(data, OLD, spend)
    for version in (MENDED, NEW) if differ else ():
        more = _read(data, version, spend)
        found, links = found + more[0], links + more[1]
    return found, links


def _read(data: bytes, version: int, spend: Callable[[int], bool]) -> tuple[list, list, bool]:
    """The files and links that this version finds, and whether others may find more."""
    found, links, differ, shared, changes, at, seen = [], [], False, {}, 0, 0, set()
    try:
        while at >= 0 and (at, changes) not in seen:    # it goes round in circles if it is led back
            seen.add((at, changes))
            chain: list[_More] = []
            kind, name, slash, size = _head(data, at, spend)
            while kind in MORE:
                start, at = at, at + BLOCK + _blocks(size, version)
                body = data[start + BLOCK:min(at, start + BLOCK + MAX_META)]
                if at <= start or not spend(16 * len(body)):
                    raise ValueError
                more = _More(start, kind, shared if kind == b"g" else dict(shared) if kind in b"xX" else {}, [], [])
                before = list(shared.items())
                if kind in b"KL":
                    more.says[TARGET if kind == b"K" else b"path"] = _text(body[:MAX_NAME])
                else:
                    _pax(body, version, more)
                changes += before != list(shared.items())
                chain.append(more)
                kind, name, slash, size = _head(data, at, spend)
            empty = kind in EMPTY or slash and (version == OLD or not chain)
            differ = differ or bool(chain) and (slash or any(b"size" in more.says for more in chain))
            head, start, stored, parts = at, at + BLOCK, size, None
            target = shared.get(TARGET, _text(data[at + 157:at + 257]))
            if kind == b"S":
                start, size, parts = _old_map(data, at, spend)
            else:
                name, size = _applied(name, size, shared)
            at = start + (0 if empty else _blocks(stored, version))
            for more in reversed(chain):
                parts, start = _map(data, more, start, parts, spend)
                if more.kind != b"g":
                    name, size = _applied(name, size, more.says)
                    target = more.says.get(TARGET, target)
                    if b"size" in more.says:
                        stored = more.says[b"size"] if version == NEW else size
                        at = (head + BLOCK if version == NEW else start) + (0 if empty else _blocks(stored, version))
                    head = more.at
            if parts is not None:
                empty = empty or not parts
            elif size < 0:                              # it copies so much then, or nothing if there is less
                size %= COPY
                empty = empty or start + size > len(data)
            if "\0" in name:
                continue
            if not empty:                               # a slash at the end doesn't matter for a file
                found.append((name, start, size, parts or ()))
            if kind in (b"1", b"2") and target and "\0" not in target and spend(4 * len(name + target)):
                links.append((name, target, kind == b"1"))
    except ValueError:                                  # it stops there
        pass
    return found, links, differ


def _head(data: bytes, at: int, spend: Callable[[int], bool]) -> tuple[bytes, str, bool, int]:
    """The kind, name and size in this header, and whether it is that of a folder in the oldest format, which had a name
    with a slash at the end instead of a kind of its own. ValueError if it is no header."""
    block = data[at:at + BLOCK]
    if len(block) < BLOCK or not spend(1000):
        raise ValueError
    total, *_, size = [_number(block[start:end]) for start, end in NUMBERS]
    rest = block[:148] + block[156:]
    over = sum(rest) + 8 * 0x20 - total
    if over and over != 256 * len(rest.translate(None, _ASCII)):            # the sum of signed bytes is right as well
        raise ValueError
    kind, name, folder = block[156:157], _text(block[:100]), _text(block[345:500])
    slash = kind == b"\0" and name.endswith("/")
    return kind, f"{folder}/{name}" if folder and kind not in b"LKS" else name, slash, size


def _number(field: bytes) -> int:
    if field[0] in (0x80, 0xff):
        return int.from_bytes(field[1:], "big") - (256 ** (len(field) - 1) if field[0] == 0xff else 0)
    return int(field.partition(b"\0")[0].decode("ascii").strip() or "0", 8)


def _blocks(size: int, version: int) -> int:
    if size < 0 and version != OLD:
        raise ValueError
    return -(-size // BLOCK) * BLOCK


def _text(raw: bytes) -> str:
    return raw.partition(b"\0")[0].decode("utf-8", "replace")


def _applied(name: str, size: int, says: dict) -> tuple[str, int]:
    """The name and size of a file, by what a pax header says about it. The last one counts."""
    for key, value in says.items():
        if key in NAMES:
            name = value
        elif key in SIZES:
            if value is None:
                raise ValueError
            size = value
    return name, size


def _pax(body: bytes, version: int, more: _More) -> None:
    """Take in the lines of a pax header, like "14 path=a.txt". Older versions stop at one that makes no sense, but
    mind those in front of it."""
    at = equals = 0
    while at < len(body) and (version == OLD or body[at]):
        m = _RECORD.match(body, at)
        if m and equals < m.end():
            equals = body.find(b"=", m.end()) % (len(body) + 1)
        right = m is not None and m.end() < equals < len(body)
        end = at + int(m[1].lstrip(b"0")[:20] or b"0") - 1 if right else at
        if right and end < at or version != OLD and not (right and equals < end < len(body) and body[end] == 10):
            raise ValueError
        if not right:
            break
        key = body[m.end():min(equals, m.end() + 30)]
        if key in KEYS:
            text = body[equals + 1:end]
            if key == b"GNU.sparse.offset":
                more.places.append(text)
            elif key == b"GNU.sparse.numbytes":
                more.lengths.append(text)
            else:
                more.says[key] = _meaning(key, text)
        at = end + 1


def _meaning(key: bytes, raw: bytes):
    """What a line of a pax header says: a name, a number or the parts of a file with holes. None if it makes no sense,
    which Python only minds if there is a file that this is about."""
    text = raw.decode("utf-8", "replace")
    if key in NAMES or key == TARGET:
        return text[:MAX_NAME].rstrip("/") if key == b"path" else text[:MAX_NAME]
    try:
        if key == b"GNU.sparse.map":
            numbers = [int(number[:5000]) for number in text.split(",")]
            return _parts(numbers[::2], numbers[1::2])
        return int(text[:5000]) if key in SIZES else text       # newer versions take no more than 4,300 digits
    except ValueError:
        return 0 if key == b"size" else None


def _parts(places: list[int], lengths: list[int]) -> tuple:
    """Where the parts of a file with holes belong, without the empty ones. Nothing, if it can't put them there."""
    parts = tuple(part for part in zip(places, lengths) if part[1])[:MAX_PARTS]
    return parts if min(map(min, parts), default=0) >= 0 else ()


def _map(data: bytes, more: _More, start: int, parts: tuple | None, spend: Callable[[int], bool]) -> tuple:
    """Where the parts of a file with holes belong by this pax header, and where its contents start."""
    says = more.says
    if b"GNU.sparse.map" in says:
        if says[b"GNU.sparse.map"] is None:
            raise ValueError
        return says[b"GNU.sparse.map"], start
    if b"GNU.sparse.size" in says:
        return _parts(*([int(text[:5000].decode()) for text in texts] for texts in (more.places, more.lengths))), start
    if says.get(b"GNU.sparse.major") != "1" or says.get(b"GNU.sparse.minor") != "0":
        return parts, start
    numbers, place, end = [], start, start + BLOCK      # it stands in front of them, a number in each line
    while not numbers or len(numbers) <= 2 * numbers[0]:
        line = data.find(b"\n", place, end)
        if line < 0 and numbers:
            end += BLOCK
            line = data.find(b"\n", place, end)
        if line < 0 or numbers and numbers[0] > MAX_PARTS or not spend(100):
            raise ValueError
        numbers.append(int(data[place:line]))
        place = line + 1
    return _parts(numbers[1::2], numbers[2::2]), end


def _old_map(data: bytes, at: int, spend: Callable[[int], bool]) -> tuple[int, int, tuple]:
    """The map of holes in the header itself and in more blocks behind it: where the contents start then, the size of
    the file, and where its parts belong."""
    block = data[at:at + BLOCK]
    real, raw, more, places, lengths = _number(block[483:495]), block[386:482], block[482], [], []
    while True:
        at += BLOCK
        for i in range(0, len(raw), 24):
            place, length = _number(raw[i:i + 12]), _number(raw[i + 12:i + 24])
            if place and length or len(raw) < 100:      # in the other blocks it passes over a part at the start
                places.append(place)
                lengths.append(length)
        if not more:
            return at, real, _parts(places, lengths)
        raw, more = data[at:at + 504], data[at + 504:at + 505] != b"\0"
        if len(raw) < 504 or len(places) > MAX_PARTS or not spend(1000):
            raise ValueError
