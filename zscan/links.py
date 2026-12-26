"""Links in an archive that lead out of the folder it unpacks to.

An archive can hold a link, and then a file whose path goes through it: if "x" leads to C:\\Users, "x/a.exe" ends up
there. A file with the name of a link can also be written to where that leads. The programs that unpack archives should
refuse this, but many had a way around their check: UnRAR (CVE-2022-30333), 7-Zip (CVE-2025-11001), pip (CVE-2025-8869),
npm's reader (CVE-2026-23745 and others), and 16 more that researchers found in 2026 (Liu et al., "Wormholes in the File
System", USENIX Security).

A link that leads out is nothing unusual, as packages for Linux have many. But no honest archive has files behind one:
the program that makes an archive doesn't go through links.

Programs differ in when they make a link, and which one if a name has several. So this doesn't unpack in one order, but
finds every place that a path can lead to.
"""
from __future__ import annotations

import re
import struct
import unicodedata
from typing import Iterable, NamedTuple

from .names import RUNS, ending, short

STEPS = 2_000_000           # parts of paths that are gone through for one archive, twice
ROUNDS = 64                 # Windows follows 63 links in one path, Linux 40, and the Mac 32
LONGEST = 1000              # characters of a name. No system has names of more than 255
LONGEST_TARGET = 4096       # letters of a target. No system takes so many, and 7-Zip makes a file of so many bytes
ENOUGH = LONGEST_TARGET * 4     # bytes of a member that it takes to know its target

THROUGH = "Member goes through a link out of the folder it unpacks to"
HARD = "Hard link to a file out of the folder it unpacks to"
REMOTE = "Link to a place on another computer"
TANGLED = "Links that lead to more places than can be followed"

_ELSEWHERE = re.compile(r"[\\/]|[A-Za-z]:")
_REMOTE = re.compile(r"\\\\(?![?.]\\)[^\\/]|\\(?:\\\?|\?\?)\\UNC\\", re.I)


class Link(NamedTuple):
    name: str
    target: str             # a path from the folder that the link is in, or for a hard link from the top of the archive
    hard: bool = False      # it is another name of a file
    copy: bool = False      # it only becomes one as programs copy that file
    file: bool = False      # other programs make a file of it


class _Way(NamedTuple):
    """What a link leads to."""
    link: Link
    path: list[str]
    out: bool               # it doesn't start in the folder of the link


class _Place:
    """A file, a folder or a link, or several of these if programs make different ones."""
    __slots__ = "folder", "names", "ways", "ends", "real"

    def __init__(self, folder: _Place | None):
        self.folder = folder                            # None for the folder that the archive unpacks to
        self.names: dict[str, _Place] = {}              # what is in it
        self.ways: dict[Link, _Way] = {}                # the links that are made here,
        self.ends: dict[_Place | None, _Way] = {}       # and where they lead to (None: out), by which link
        self.real = False                               # it can also be a folder, as the path of a member goes this way


class _Tangled(Exception):
    pass


class _Tree:
    """All places that have to do with the links of an archive."""

    def __init__(self):
        self.top = _Place(None)
        self.links: list[_Place] = []
        self.steps = STEPS
        self.news = 0

    def spend(self, steps: int) -> None:
        self.steps -= steps
        if self.steps < 0:
            raise _Tangled

    def parts(self, path: str) -> list[str]:
        """The names in a path. Windows and the Mac take "Link", "LINK" and "link." for the same."""
        path = path.replace("\\", "/")
        self.spend(path.count("/") + 1)
        out = []
        for part in path.split("/"):
            part = part[:LONGEST]
            part = (part if part.isascii() else unicodedata.normalize("NFKC", part)).casefold()
            if part.strip(" ") not in ("", "."):
                out.append(".." if part.strip(" ") == ".." else part.rstrip(" ."))
        return out

    def walk(self, path: Iterable[str], own: bool = False, new: bool = True, way: _Way | None = None,
             link: _Place | None = None) -> dict[_Place | None, _Way | None]:
        """All places that a path can lead to, each with the link that leads there. None stands for whatever is out of
        the folder. The path is that of a member if `own` is set, or the target of a link if that is given. Names that
        aren't known have no links behind them, and are left out if `new` isn't set."""
        start = link.folder if link and link.folder else self.top
        places: dict[_Place | None, _Way | None] = {start: way}
        out: list[_Way | None] = [start.ends[None]] if own and None in start.ends else []
        trail = [places]
        for part in path:
            ahead: dict[_Place | None, _Way | None] = {}
            if part == "..":
                trail.pop()
                ahead.update(trail.pop() if trail else ())      # for Windows, which leaves out what is in front of it
            self.spend(len(places) + len(ahead))
            for place, by in places.items():
                if part == "..":
                    if place.folder is None:
                        out.append(by)
                    else:
                        ahead.setdefault(place.folder, by)
                    continue
                there = place.names.get(part)
                if there is None:
                    if not new:
                        continue
                    there = self.new(place, part)
                if there is link:
                    continue                # a loop
                there.real |= own
                if there.real or not there.ways:
                    ahead.setdefault(there, by)
                self.spend(len(there.ends))
                for end, other in there.ends.items():
                    if end is None:
                        out.append(other)
                    else:
                        ahead.setdefault(end, way or other)
            places = ahead
            trail.append(places)
        if out:
            places[None] = next((by for by in out if by), None)
        return places

    def new(self, place: _Place, name: str) -> _Place:
        self.spend(10)
        place.names[name] = there = _Place(place)
        return there

    def add(self, place: _Place, way: _Way) -> None:
        """There is a link in this place."""
        if way.link not in place.ways:
            if not place.ways:
                self.links.append(place)
            place.ways[way.link] = way
            self.news += 1

    def follow(self, place: _Place) -> None:
        """Where the links in this place lead to."""
        for way in place.ways.values():
            out = way.out or place.folder is None and way.path  # what the whole folder is a link to is somewhere else
            for end, by in ({None: way} if out else self.walk(way.path, way=way, link=place)).items():
                if end not in place.ends:
                    place.ends[end] = by
                    self.news += 1

    def grow(self, links: list[tuple[list[str], _Way]], folders: Iterable[Iterable[str]]) -> None:
        """Puts each link where it ends up if its path goes through others, until nothing new comes of it."""
        for _ in range(ROUNDS):
            news = self.news
            for path, way in links:
                ways = self.at(way) if way.link.hard else [way]     # another name of a link is a link, too
                inside = path and path[-1] != ".."
                for place in self.walk(path[:-1] if inside else path, own=True):
                    if place is not None:
                        there = (place.names.get(path[-1]) or self.new(place, path[-1])) if inside else place
                        for one in ways:
                            self.add(there, one)
            for folder in folders:
                self.walk(folder, own=True, new=False)
            for place in self.links:
                self.follow(place)
            if news == self.news:
                break

    def out(self, place: _Place, but: Link | None) -> _Way | None:
        """The link by which this place leads out of the folder, if there is another one than that."""
        if None not in place.ends or but is None:
            return place.ends.get(None)
        self.spend(10 * len(place.ways))
        for way in place.ways.values():
            if way.link != but and (out := way if way.out else self.walk(way.path, way=way, link=place).get(None)):
                return out
        return None

    def places(self, path: list[str], link: _Place | None = None) -> list[_Place]:
        """Where a file or a link with this path can be, or what a link in that place names."""
        return [place.names.get(path[-1]) or self.new(place, path[-1])
                for place in (self.walk(path[:-1], link=link) if path and path[-1] != ".." else ()) if place]

    def at(self, way: _Way) -> list[_Way]:
        """The links that are in this place. Programs leave out a slash in front."""
        found: list[_Way] = []
        if way.path:
            for place in self.walk(way.path[:-1]):
                there = place.names.get(way.path[-1]) if place else None
                found += there.ways.values() if there else ()
        return found


class Links:
    """What the links in an archive do. The names are those of the files in it, and also of folders if they end in a
    slash."""

    def __init__(self, links: Iterable[Link], names: Iterable[str]):
        self.links = list(dict.fromkeys(links))
        self.entries: list[tuple[list[str], _Way]] = []
        self.files: list[tuple[list[str], str, tuple[str, ...], Link | None]] = []
        self.folders: dict[tuple[str, ...], None] = {}      # each once, always in the same order
        self.tree, self.tangled = _Tree(), False
        if not self.links:
            return
        files = dict.fromkeys([*((name, None) for name in [*names, *(link.name for link in self.links if link.copy)]),
                               *((link.name, link) for link in self.links if link.file and not link.copy)])
        parts = self.tree.parts
        try:
            for link in self.links:
                out = bool(_ELSEWHERE.match(link.target))
                self.entries.append((parts(link.name), _Way(link, parts(link.target), out)))
            for name, own in files:
                path = parts(name)
                self.files.append((path, name, tuple(path if name.endswith(("/", "\\")) else path[:-1]), own))
                self.folders[self.files[-1][2]] = None
            self.tree.grow([entry for entry in self.entries if not entry[1].link.copy], self.folders)
        except _Tangled:
            self.tangled = True

    def tricks(self) -> list[tuple[int, str, str]]:
        """What they are for if it is an attack, as (severity, title, detail)."""
        entries = [(path, way) for path, way in self.entries if not way.link.copy]
        many = sum(not link.copy for link in self.links)
        if not many:
            return []
        hits: dict[str, list] = {}      # title -> severity, how many, what is said about the first one

        def add(severity: int, title: str, text: str) -> None:
            hits.setdefault(title, [severity, 0, text])[1] += 1

        def through(name: str, path: list[str], way: _Way) -> None:
            link, target = f'"{short(way.link.name)}"', f'to "{short(way.link.target)}"'
            add(4, THROUGH, f"{link} is also a link {target}" if path == paths[way.link] else
                f'"{short(name)}" goes through {link}, a link {target}')

        tree, paths = self.tree, {way.link: path for path, way in entries}
        count = f"{many:,} link{'s' * (many > 1)}"
        if self.tangled:
            add(4, TANGLED, count)
        tree.steps = STEPS
        try:
            members = None
            for path, way in entries:
                link = way.link
                by = tree.walk(path[:-1], own=True).get(None)
                if by and by.link != link:
                    through(link.name, path, by)
                if not link.hard:
                    if _REMOTE.match(link.target):
                        add(3, REMOTE, f'"{short(link.name)}" is a link to "{short(link.target)}"')
                elif way.out or None in tree.walk(way.path[:-1]):
                    members = members or {tuple(path) for path, *_ in [*entries, *self.files]}
                    if tuple(way.path) not in members:
                        add(4, HARD, f'"{short(link.name)}" is a hard link to "{short(link.target)}"')
            walks = {folder: tree.walk(folder, own=True, new=False) for folder in self.folders}
            for path, name, folder, own in self.files:
                places = walks[folder]
                by = places.get(None)
                if by and own:
                    continue                                    # it was counted as a link
                if not by and len(folder) < len(path):
                    tree.spend(len(places))
                    there = [place.names.get(path[-1]) for place in places if place]
                    by = next((out for place in there if place and (out := tree.out(place, own))), None)
                if by:
                    through(name, path, by)
        except _Tangled:
            hits.setdefault(TANGLED, [4, 1, count])
        return [(severity, title, text if many == 1 else f"{many} members, e.g. {text}")
                for title, (severity, many, text) in hits.items()]

    def aliases(self) -> dict[str, list[str]]:
        """The files that should be looked at under the name of a link as well. Its ending can decide what a file is:
        what is only text as a.txt can be a script as a.js. One link is given for each ending."""
        if not any(ending(way.link.name) in RUNS for _, way in self.entries):
            return {}
        found: dict[str, dict[str, str]] = {}
        tree = self.tree
        tree.steps = STEPS
        ways: dict[_Place, list[_Way]] = {}             # the links in each place,
        others: dict[_Place, dict[str, str]] = {}       # and by which links it can be reached, for each ending
        todo: list[tuple[_Place, str]] = []

        def reach(place: _Place, last: str, name: str) -> None:
            if last not in others.setdefault(place, {}):
                others[place][last] = name
                todo.append((place, last))

        try:
            for path, way in self.entries:
                for place in tree.places(path):
                    ways.setdefault(place, []).append(way)
                    if (last := ending(way.link.name)) in RUNS:
                        reach(place, last, way.link.name)
            for place, last in todo:                    # it grows
                for way in ways.get(place, ()):
                    for there in tree.places(way.path, None if way.link.hard or way.out else place):
                        reach(there, last, others[place][last])
            for path, name, folder, _ in self.files:
                for place in tree.places(path) if len(folder) < len(path) else ():
                    for last, other in others.get(place, {}).items():
                        if last != ending(name):
                            found.setdefault(name, {}).setdefault(last, other)
        except _Tangled:
            pass                                        # tricks() says so
        return {name: list(names.values()) for name, names in found.items()}


def made(name: str, attributes: int, body: bytes | None, file: bool = False) -> Link | None:
    """The link that programs make of this member of a zip archive or 7-Zip file. The upper half of the attributes is
    its mode on Unix. What is in it is the target, or else what Windows keeps of a link, which only 7-Zip reads. If
    `file` is set, only 7-Zip makes a link of it at all."""
    unix, long = attributes >> 28 == 0xA, len(body or b"") >= LONGEST_TARGET
    if not body or not (unix or attributes & 0x400 and not long):
        return None
    found = target(body) if unix else reparsed(body)
    return Link(name, found, file=file or long or not unix) if found else None


def target(body: bytes) -> str:
    """The target of a link that programs keep as its contents. They read it up to a NUL, whatever is behind that."""
    found = text(body[:ENOUGH])
    return found if len(found) < LONGEST_TARGET else ""


def text(body: bytes) -> str:
    return body.partition(b"\0")[0].decode("utf-8", "replace")


def reparsed(data: bytes) -> str:
    """The target of a link as Windows keeps it: a symbolic link, a junction, or one made in its Linux subsystem."""
    tag = int.from_bytes(data[:4], "little")
    if tag == 0xA000001D:
        return text(data[12:])
    start = {0xA000000C: 20, 0xA0000003: 16}.get(tag, len(data))
    for at in (8, 12) if start < len(data) else ():         # where it leads to, or else what Windows shows of that
        place, length = struct.unpack_from("<HH", data, at)
        if target := data[start + place:start + place + length].decode("utf-16-le", "replace"):
            return target
    return ""
