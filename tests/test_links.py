"""Links in archives (links.py). An archive can hold a link that leads out of the folder, and then a file whose path goes
through it. Programs should refuse that, and many had a way around their check."""
import io
import struct
import time
import warnings
import zipfile

import pytest

from zscan import libarchive, links
from zscan.archives import Budget, Limits, iter_members
from zscan.links import Link
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from rar_samples import file3, file5, link5, number, quick_open, rar3, rar5, record, stream5
from samples import EICAR, build_xar
from sevenzip_samples import stored_7z
from tar_samples import entry, tar

THROUGH = "Member goes through a link out of the folder it unpacks to"
HARD = "Hard link to a file out of the folder it unpacks to"
REMOTE = "Link to a place on another computer"
TANGLED = "Links that lead to more places than can be followed"


def judge(some: list, names=()) -> dict:
    """The findings about these links and the names of these files, as severity by title."""
    return {title: severity for severity, title, _ in links.Links([Link(*link) for link in some], names).tricks()}


def detail(some: list, names=()) -> str:
    return links.Links([Link(*link) for link in some], names).tricks()[0][2]


# ---------------------------------------------------------------- files that end up out of the folder

@pytest.mark.parametrize("target", [
    "/etc", "/", "..", "../..", "a/../..", "../x", "./../x", "C:\\Users\\Public", "c:/Users", "C:", "\\Windows",
    "..\\..\\x", "\\\\?\\C:\\Users", "\\??\\C:\\Users", "/../etc", "a//..//..", "D:relative"])
def test_a_file_behind_a_link_out_of_the_folder(target):
    """As in 7-Zip's CVE-2025-11001, or a file with the name of the link, as in UnRAR's CVE-2022-30333."""
    for name in "x/a.exe", "x\\a.exe", "x/deep/a.exe", "./x/a.exe", "/x/a.exe", "x":
        assert judge([("x", target)], ["b.txt", name]) == {THROUGH: 4}, name
    assert judge([("x", target)], ["b.txt", "xy/a.exe", "y/x/a.exe", "x.exe"]) == {}


def test_the_folder_of_the_link():
    """Its target is a path from there."""
    for target, out in ("..", 0), ("../b", 0), ("../..", 1), ("../a/../..", 1), ("/", 1), ("../../top", 1), ("a/../..", 0):
        assert judge([("top/x", target)], ["top/x/a"]) == ({THROUGH: 4} if out else {}), target


@pytest.mark.parametrize("target", ["y", "./y", "top/../y", "y/..", ".", "", "y/z", "C", "..a", "...", "ab:c"])
def test_a_link_that_stays_in_the_folder(target):
    assert judge([("x", target)], ["x/a.exe", "y/b.txt", "x"]) == {}


def both(name: str, target: str) -> tuple:
    """A link for some programs, and a file for others."""
    return name, target, False, False, True


def test_a_link_that_is_a_file_for_some_programs():
    """UnRAR writes it to where another link of that name leads."""
    out = ("x", "/etc")
    for some in [out, both("x", "text")], [both("x", "text"), out], [out, both("x", "/etc")]:
        assert judge(some) == {THROUGH: 4}
    for some in [("x", "y"), ("y", "/etc"), both("x", "text")], [("x", "y"), both("x", "y"), ("y", "..")]:
        assert judge(some) == {THROUGH: 4}
    assert detail([both("x", "/usr"), out]) == '"x" is also a link to "/etc"'
    # It doesn't go through itself. Two links of the same name are nothing unusual, and nor is a link to one that leads out.
    for some in ([both("x", "/etc")], [both("x", "y"), ("y", "/etc")], [("x", "a"), both("x", "/etc")], [("x", "/usr"), out],
                 [both("x", "/etc"), both("x", "/etc")], [("d", "."), both("d/x", "/etc")]):
        assert judge(some) == judge(some[::-1]) == {}, some
    # Behind a link it counts once.
    assert detail([out, both("x/a", "text")]) == '"x/a" goes through "x", a link to "/etc"'


def test_ordinary_links():
    """Packages for Linux and Mac programs have many, also out of the folder, but no files behind those."""
    some = [("usr/lib/libx.so", "libx.so.1"), ("usr/lib/libx.so.1", "libx.so.1.2.3"), ("var/run", "/run"),
            ("etc/alternatives/vi", "/usr/bin/vim"), ("usr/bin/vi", "/etc/alternatives/vi"), ("usr/doc/x", "../lib/x"),
            ("A.framework/Versions/Current", "A"), ("A.framework/Resources", "Versions/Current/Resources"),
            ("etc/mtab", "../proc/self/mounts"), ("dev/fd", "/proc/self/fd")]
    names = ["usr/lib/libx.so.1.2.3", "usr/bin/vim", "usr/lib/x/a", "A.framework/Versions/A/Resources/Info.plist", "etc/a"]
    assert judge(some, names) == {}
    assert judge([*some, ("a", "b", True), ("usr/bin/ex", "usr/bin/vim", True)], names) == {}


def test_what_the_report_says():
    assert detail([("x", "/etc")], ["x/cron.d/a"]) == '"x/cron.d/a" goes through "x", a link to "/etc"'
    assert detail([("x", "/etc")], ["x"]) == '"x" is also a link to "/etc"'
    assert detail([("x", "..\\..")], ["x/a", "b", "x/c"]) == '2 members, e.g. "x/a" goes through "x", a link to "..\\.."'
    assert detail([("a", "b"), ("b", "/")], ["a/c"]) == '"a/c" goes through "b", a link to "/"'
    assert detail([("a", "/etc/passwd", True)]) == '"a" is a hard link to "/etc/passwd"'
    assert detail([("a", "\\\\host\\share\\b.exe")]) == '"a" is a link to "\\\\host\\share\\b.exe"'
    assert len(detail([("a" * 9000, "/" + "b" * 9000)], ["a" * 9000 + "/c"])) < 700


def test_a_copy_of_a_file():
    """The program that unpacks it makes a file. Where it gets the contents from does no harm."""
    assert judge([("a", "../b", True, True), ("c", "/etc/passwd", True, True)]) == {}
    assert judge([("x", "/etc"), ("x/a", "b.txt", True, True)], ["b.txt"]) == {THROUGH: 4}
    assert judge([("x", "/etc"), ("x", "b.txt", True, True)], ["b.txt"]) == {THROUGH: 4}
    assert judge([("x", "../" * 3_000_000, True, True)], ["b.txt"]) == {}       # too much to follow, but it isn't a link
    # It counts once, also if it has contents of its own.
    assert detail([("x", "/etc"), ("x/a", "b.txt", True, True, True)]) == '"x/a" goes through "x", a link to "/etc"'


def test_links_to_links():
    assert judge([("a", "b"), ("b", "c"), ("c", "..")], ["a/x"]) == {THROUGH: 4}
    assert judge([("a", "b"), ("b", "c"), ("c", "d")], ["a/x"]) == {}
    # node-tar's CVE-2026-26960: each of the two is harmless.
    up = [("a/b/c/up", "../.."), ("a/b/escape", "c/up/../..")]
    assert judge(up, ["a/b/escape/x"]) == {THROUGH: 4} and judge(up, ["a/b/c/up/x", "a/x"]) == {}
    # Linux goes through the first link here, and then back from where that leads.
    assert judge([("dot", "."), ("x", "dot/..")], ["x/a"]) == {THROUGH: 4}
    assert judge([("dot", "."), ("x", "a"), ("dot/../../x", "b")]) == {THROUGH: 4}
    assert judge([("deep", "a/b/c"), ("x", "deep/../..")], ["y/a"]) == {}
    assert judge([("a", "."), ("a/../b", "c")]) == {THROUGH: 4}
    assert judge([("a", "b/.."), ("a/b", "a/..")]) == {}
    # In a loop
    assert judge([("a", "b"), ("b", "a"), ("c", "c"), ("d", "d/../d/..")], ["a/x", "b", "c/x", "d/x"]) == {}


def test_what_windows_leaves_out():
    """It takes "x/.." out of a path before it looks where x leads."""
    assert judge([("deep", "a/b/c"), ("x", "deep/../..")], ["x/a"]) == {THROUGH: 4}
    assert detail([("deep", "a/b/c"), ("x", "/etc")], ["deep/../x/a"]) == '"deep/../x/a" goes through "x", a link to "/etc"'
    name = "y/../deep/z/../../x/a"
    assert detail([("deep", "a/b/c"), ("x", "..")], [name]) == f'"{name}" goes through "x", a link to ".."'
    assert judge([("deep", "a/b/c"), ("x", "deep/../../../a")], ["x/a"]) == {THROUGH: 4}
    assert judge([("x", "x/../..")], ["x/a"]) == {THROUGH: 4}
    assert judge([("deep", "a/b/c"), ("x", "deep/../../a", True)]) == {HARD: 4}
    deep = "deep", "a/b/c"
    for some, names in ([deep, ("x", "deep/..")], ["x/a"]), ([deep, ("x", "/etc")], ["deep/x/../a", "a/b/x"]):
        assert judge(some, names) == {}


def test_a_link_behind_a_link():
    """The second one is made in another place then."""
    assert judge([("a", "/etc"), ("a/b", "c")]) == {THROUGH: 4}
    assert judge([("a", "b"), ("a/c", "..")], ["b/c/x"]) == {}
    assert judge([("a", "b"), ("a/c", "../..")], ["b/c/x"]) == {THROUGH: 4}
    assert judge([("a", "b"), ("a/c", "d"), ("a/c/e", "/etc")], ["b/d/e"]) == {THROUGH: 4}


def test_many_ways_to_write_a_name():
    """Windows and the Mac take these for the same, and node-tar had to learn that (CVE-2021-37701)."""
    for link, name in ("Link", "link"), ("\u00e4", "a\u0308"), ("x", "x."), ("x", "x "), ("\ufb01x", "FIX"), ("a/b", "A\\B"):
        assert judge([(link, "/etc")], [f"{name}/a"]) == {THROUGH: 4}
    assert judge([("...", "/etc")], [".../a"]) == {THROUGH: 4}


def test_one_name_and_two_links():
    """A program takes the first, or the last one."""
    for targets in ("/etc", "a"), ("a", "/etc"):
        assert judge([("x", target) for target in targets], ["x/b"]) == {THROUGH: 4}


def test_a_link_in_an_empty_folder():
    assert judge([("a/a", "../../c")], ["a/"]) == {}


def test_a_file_that_becomes_a_link():
    """What leads to its name doesn't lead to a folder."""
    some = [("d/b", "/etc"), ("x", "d/a"), ("d/a", "."), ("y", "x/../b")]
    assert judge(some, ["y/f", "d/a"]) == {} and judge(some, ["y/f", "d/a/"]) == {THROUGH: 4}


def test_a_folder_that_becomes_a_link():
    """It isn't one yet when the file is written, or it can't become one as there is something in it."""
    for target in "d", "d/..", "e", "d/e", "e/../d", "../d":
        for some in [("d/x", "/etc"), ("d", target)], [("d", target), ("d/x", "/etc")]:
            assert judge(some, ["d/x/a"]) == {THROUGH: 4}
    some = [("d/b", "/etc"), ("x", "d/a"), ("d/a", "."), ("y", "x/../b")]
    assert judge(some, ["y/f"]) == {}
    assert judge(some, ["y/f", "d/a/c"]) == judge(some, ["d/a/", "y/f"]) == {THROUGH: 4}
    assert judge([*some, ("d/a/c", "e")], ["y/f"]) == {THROUGH: 4}


def test_a_way_back():
    """Programs make the folders that a name goes through, even if the next part of it leads back."""
    for name in "new/../x/a", "new/../x", "b/c/../../x/a", "new/.. /x/a", "x/../a":
        assert judge([("x", "/etc")], [name]) == {THROUGH: 4}, name
    assert judge([("x", "/etc")], ["new/../y/a", "new/x/../a", "new/../new/x"]) == {}


def test_a_folder_behind_a_link():
    assert judge([("x", "/etc")], ["x/a/"]) == {THROUGH: 4} and judge([("x", "y")], ["x/a/", "x/"]) == {}


def test_the_folder_itself_as_a_link():
    for name in ".", "./", "", "a/..":
        assert judge([(name, "/etc")], ["a.txt"]) == {THROUGH: 4} and judge([(name, "/etc")]) == {}
        assert judge([(name, "b")], ["a.txt"]) == {THROUGH: 4}              # it is next to that folder then
        assert judge([(name, ".")], ["a.txt"]) == judge([("x", "/etc")], [name]) == {}
    assert judge([(".", "/etc"), ("x", "y", True)]) == {THROUGH: 4}
    assert detail([(".", "b"), (".", "c")], ["a.txt"]) == '2 members, e.g. "." is also a link to "b"'


# ---------------------------------------------------------------- hard links

def test_hard_links():
    """These give a file another name, and what is written into the one is in the other as well."""
    for target in "/etc/passwd", "../a", "a/../../b", "C:\\Windows\\a", "\\a", ".. /a":
        assert judge([("x", target, True)], ["b.txt"]) == {HARD: 4}
    for target in "a.txt", "./a.txt", "b/../a.txt", "missing.txt", "b/c":
        assert judge([("d/x", target, True)], ["a.txt"]) == {}
    # GNU tar's option -P keeps absolute names.
    assert judge([("/home/x", "/home/a", True)], ["/home/a"]) == {}
    assert judge([("../x", "../a", True)], ["../a"]) == {}
    # node-tar's CVE-2026-24842 and CVE-2026-26960
    assert judge([("d/x", "../secret.txt", True)], ["a.txt"]) == {HARD: 4}
    assert judge([("up", ".."), ("x", "up/secret.txt", True)]) == {HARD: 4}


def test_a_hard_link_to_a_link():
    """It is the same link, with another name."""
    assert judge([("s", "/etc/passwd"), ("h", "s", True)]) == {}
    assert judge([("s", "/etc/passwd"), ("h", "s", True)], ["h"]) == {THROUGH: 4}
    assert judge([("h", "s", True), ("s", "/etc")], ["h/a"]) == {THROUGH: 4}
    assert judge([("a/s", ".."), ("h", "a/s", True)], ["h/a"]) == {THROUGH: 4}         # there it leads out
    assert judge([("s", "/etc"), ("h", "/s", True)], ["h/a"]) == {THROUGH: 4}           # programs leave out the slash
    # What it is another name of only comes about as another link goes through a third one, and leads nowhere there.
    assert judge([("h", "x/s", True), ("a/s", "s"), ("a", "x"), ("s", "/etc")], ["h/a"]) == {THROUGH: 4}


def test_a_hard_link_to_the_folder():
    """No system makes one."""
    for target in ".", "", "a/..":
        assert judge([("h", target, True)], ["h/a"]) == {}


# ---------------------------------------------------------------- other computers

def test_links_to_other_computers():
    """Windows logs in there when it only looks at such a link."""
    for target in ("\\\\host\\share", "\\\\10.0.0.1\\a\\b.exe", "\\\\?\\UNC\\host\\share", "\\??\\UNC\\host\\share\\a",
                   "\\\\host@80\\share", "\\\\?\\unc\\host\\share"):
        assert judge([("x", target)]) == {REMOTE: 3} and judge([("x", target)], ["x/a"]) == {REMOTE: 3, THROUGH: 4}
        assert judge([("x", target, True)]) == {HARD: 4}
    for target in "\\\\?\\C:\\a", "\\\\.\\pipe\\a", "\\??\\C:\\a", "//usr/lib", "\\a\\b", "\\\\?\\Volume{0}\\a", "\\\\":
        assert judge([("x", target)]) == {}


# ---------------------------------------------------------------- whole scans

TEXT, X = b"a harmless text\r\n", b"var a = 1;\r\n"


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def scan(scanner, tmp_path, data: bytes, name: str = "a.tar"):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def found(rep) -> dict:
    """What was found, as severity by title. On Windows a flagged file on disk also gets a note on its signature."""
    return {f.title: f.severity for f in rep.findings if f.source != "signature"}


def link(name: str, target: str, hard: bool = False) -> bytes:
    return entry(name, kind="1" if hard else "2", link=target)


def test_what_a_scan_says(scanner, tmp_path):
    rep = scan(scanner, tmp_path, tar(link("x", "/etc"), entry("x/cron.d/a", TEXT)))
    assert rep.verdict == "suspicious" and found(rep) == {THROUGH: 4}
    assert [f.detail for f in rep.findings] == ['"x/cron.d/a" goes through "x", a link to "/etc"']
    assert [c.path.split("!")[1] for c in rep.children] == ["x/cron.d/a"] and not rep.partly_scanned
    rep = scan(scanner, tmp_path, tar(link("x", "/etc"), link("y", "a.txt", True), entry("a.txt", TEXT)))
    assert rep.verdict == "clean" and found(rep) == {} and not rep.partly_scanned


def test_the_names_of_links_are_checked_as_well(scanner, tmp_path):
    climbs = "Member name climbs out of the folder it unpacks to"
    assert found(scan(scanner, tmp_path, tar(link("../x", "a.txt"), entry("a.txt", TEXT)))) == {climbs: 4}
    # What programs disagree about is one link all the same.
    data = tar(link("../x", "a"), link("../x", "b"), entry("../x", TEXT))
    rep = scan(scanner, tmp_path, data)
    assert [f.detail for f in rep.findings if f.title == climbs] == ["../x"]


def test_a_link_with_another_ending(scanner, tmp_path):
    """What is only text as a.txt is a script as a.js."""
    files = [entry("d/a.txt", X), entry("d/b.txt", EICAR)]
    for some, more in (
            ([link("b.js", "d/a.txt", True)], ["b.js"]), ([link("d/c.js", "./a.txt")], ["d/c.js"]),
            ([link("e.js", "f"), link("f", "D\\A.TXT")], ["e.js"]),
            ([link("g.js", "h"), link("h", "d/a.txt", True)], ["g.js"]),
            ([link("b.js", "d/a.txt"), link("c.js", "d/a.txt"), link("b.bat", "d/a.txt")], ["b.js", "b.bat"]),
            ([link("b.md", "d/a.txt"), link("b.txt", "d/a.txt", True), link("c.js", "missing.txt"), link("c", "c.js")], []),
            ([link("d/b.js", "d/a.txt", True), link("d/c.bat", "a.txt", True)], ["d/b.js"]),
            ([link("a.js", "b.js"), link("b.js", "a.js")], [])):
        for data in tar(*files, *some), tar(*some, *files):
            rep = scan(scanner, tmp_path, data)
            assert sorted(c.path.split("!")[1] for c in rep.children) == sorted(["d/a.txt", "d/b.txt", *more])


def test_a_link_to_one_of_several_files(scanner, tmp_path):
    """Which one it is depends on their order and on the program. All of them are looked at."""
    one, two, three, run = entry("a.txt", TEXT), entry("./A.txt", X), entry("a.txt", EICAR), link("b.js", "a.txt", True)
    more = entry("z.txt", TEXT)
    for some in [one, two, three, run, more], [run, one, two, more, three], [one, run, more, two, three]:
        rep = scan(scanner, tmp_path, tar(*some))
        shown = [(c.path.split("!")[1], c.size) for c in rep.children]
        assert [size for name, size in shown if name == "b.js"] == [len(TEXT), len(X), len(EICAR)] and len(shown) == 7
        assert not rep.partly_scanned


def names(some: list, files: list) -> dict:
    return links.Links([Link(*link) for link in some], files).aliases()


def test_the_names_of_links_to_a_file():
    assert names([("b.js", "a.txt"), ("c.js", "a.txt"), ("d.bat", "b.js")], ["a.txt"]) == {"a.txt": ["b.js", "d.bat"]}
    assert names([("b.js", "a.js")], ["a.js"]) == names([("b.js", "a.txt")], ["b.txt"]) == {}
    # Another link has the name of the file. Some programs keep the one, and some the other.
    assert names([("b.js", "a.txt"), ("a.txt", "c.txt")], ["a.txt", "c.txt"]) == {"a.txt": ["b.js"], "c.txt": ["b.js"]}
    # Some programs make a file of this link.
    assert names([("b.js", "x"), ("x", "a.txt", False, False, True)], ["a.txt"]) == {"x": ["b.js"], "a.txt": ["b.js"]}
    # Several links or files have this name. A folder isn't looked at.
    some = [("x", "a.txt"), ("c.js", "x"), ("x", "b.txt")]
    assert names(some, ["a.txt", "b.txt"]) == {"a.txt": ["c.js"], "b.txt": ["c.js"]}
    several = ["a.txt", "A.txt", "./a.txt", "a.txt.", "b.txt"]
    assert names([("c.js", "a.txt")], several) == dict.fromkeys(several[:4], ["c.js"])
    # Windows leaves out dots and blanks behind an ending.
    assert names([("c.cmd. .", "a.txt")], ["a.txt"]) == {"a.txt": ["c.cmd. ."]}
    assert names([("c.cmd", "a.cmd ")], ["a.cmd "]) == names([("c.cmd.", "a.cmd")], ["a.cmd"]) == {}
    assert names([("c.command", "a")], ["a/", "a/b"]) == names([("c.js", "..")], ["a"]) == {}
    assert names([("c.js", ".")], ["."]) == names([("c.js", "a/..")], ["a/.."]) == {}


@pytest.mark.parametrize("hard", [False, True])
def test_the_name_of_a_link_that_goes_through_others(hard):
    assert names([("d", "real"), ("b.js", "d/a.txt", hard)], ["real/a.txt"]) == {"real/a.txt": ["b.js"]}
    assert names([("d", "real"), ("b.js", "real/a.txt", hard)], ["d/a.txt"]) == {"d/a.txt": ["b.js"]}
    assert names([("d", "real/x"), ("d/b.js", "a.txt"), ("c.bat", "real/x/b.js", hard)], ["real/x/a.txt"]) == {
        "real/x/a.txt": ["d/b.js", "c.bat"]}
    for file in "a.txt", "real/a.txt":                  # on Windows, or on Linux
        assert names([("d", "real/x"), ("b.js", "d/../a.txt", hard)], [file, "x/a.txt", "real/x/a.txt"]) == {file: ["b.js"]}
    assert names([("d", "/etc"), ("b.js", "d/a.txt", hard)], ["a.txt", "d/a.txt"]) == {"d/a.txt": ["b.js"]}
    # A slash in front is left out by the programs that make a hard link of it, and by 7-Zip for others.
    assert names([("d/b.js", "/a.txt", hard)], ["a.txt", "d/a.txt"]) == {"a.txt": ["d/b.js"]}
    # Any number of hard links can follow each other.
    many = [(f"l{n}", f"l{n + 1}" if n < 300 else "a.txt", hard) for n in range(301)]
    for some in many, many[::-1]:
        assert names([*some, ("b.js", "l0", hard)], ["a.txt"]) == {"a.txt": ["b.js"]}
    assert names([("a.js", "b.js", hard), ("b.js", "a.js", hard), ("c.bat", "a.js", hard)], ["a.txt"]) == {}


def test_what_is_scanned_again_counts(tmp_path):
    """Each of these is as large as the file."""
    data = tar(entry("a.txt", bytes(5000)), *(link(f"a.{ending}", "a.txt") for ending in ("js", "bat", "vbs", "hta")))
    for room, count in (25000, 5), (24000, 4), (11000, 2), (9000, 1):
        s = Scanner(YaraEngine(community=False), own_hashes=frozenset(), limits=Limits(max_total_bytes=room))
        rep = scan(s, tmp_path, data)
        assert len(rep.children) == count
        assert rep.unscanned == ([] if count == 5 else ["a.txt: not scanned under all names of the links to it"])


def test_an_archive_is_only_read_again_as_far_as_it_has_to(tmp_path):
    """What is behind the last one of these files doesn't count twice."""
    inner = tar(entry("b.txt", bytes(1000)), entry("a.txt", bytes(5000)), link("a.js", "a.txt"), entry("a.txt", bytes(4000)),
                entry("z.txt", bytes(2500)))
    data = tar(entry("one", inner), entry("two", bytes(3000)))
    for room, missed in (len(inner) + 12500 + 10000 + 3000, 0), (len(inner) + 12500 + 10000 + 2999, 1):
        s = Scanner(YaraEngine(community=False), own_hashes=frozenset(), limits=Limits(max_total_bytes=room))
        assert len(scan(s, tmp_path, data).unscanned) == missed


def test_how_many_files_are_scanned_again(tmp_path):
    files = [entry("a.txt", b"%d" % n) for n in range(6)]
    for endings, count in (("js",), 6 + 6), (("js", "bat"), 6 + 8):
        s = Scanner(YaraEngine(community=False), own_hashes=frozenset(), limits=Limits(max_members=8))
        rep = scan(s, tmp_path, tar(*files, *(link(f"a.{ending}", "a.txt") for ending in endings)))
        assert len(rep.children) == count
        assert rep.unscanned == ["a.txt: not scanned under all names of the links to it"] * (count == 14)


# ---------------------------------------------------------------- what is a link in a zip archive

UNIX, FILE, POINT = 0o120777 << 16, 0o100644 << 16, 0x400       # the attributes of a link, a file, and a link of Windows


def members(data: bytes, kind: str = "zip", readable: bool = True, **limits) -> list:
    out = list(iter_members(data, kind, Budget(Limits(**limits))))
    assert not (readable and any("unreadable" in m.note for m in out if m.note))
    return out


def given(data: bytes, kind: str = "zip", readable: bool = True) -> list:
    """The links in an archive: name and target, and "hard" for a hard one, or "copy", and "file" if programs also make a
    file of it."""
    return [(m.link.name, m.link.target, *["copy" if m.link.copy else "hard"] * m.link.hard, *["file"] * m.link.file)
            for m in members(data, kind, readable) if m.link]


def zipped(*entries: tuple) -> bytes:
    """Each as (name, contents, attributes, system)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z, warnings.catch_warnings():
        warnings.simplefilter("ignore")                 # of names that are there twice
        for name, data, *more in entries:
            info = zipfile.ZipInfo(name)
            info.external_attr, info.create_system = [*more, *(FILE, 3)[len(more):]]
            z.writestr(info, data)
    return buf.getvalue()


def reparse(target: str, tag: int = 0xA000000C, shown: str = "") -> bytes:
    """What Windows keeps in a link: a symbolic one, or a junction (0xA0000003)."""
    one, two = target.encode("utf-16-le"), shown.encode("utf-16-le")
    body = struct.pack("<HHHH", 0, len(one), len(one), len(two)) + (bytes(4) if tag == 0xA000000C else b"") + one + two
    return struct.pack("<IHH", tag, len(body), 0) + body


def test_links_in_a_zip():
    """Only 7-Zip makes them if the system isn't Unix."""
    data = zipped(("a.txt", TEXT), ("x", b"/etc", UNIX), ("y", b"../\xc3\xbc", UNIX, 0), ("z", b"a.txt\0more", UNIX, 19))
    assert given(data) == [("x", "/etc"), ("y", "../\u00fc", "file"), ("z", "a.txt", "file")]
    # What is in it is scanned all the same, as some programs make a file of it.
    assert [(m.name, m.data) for m in members(data)][:2] == [("a.txt", TEXT), ("x", b"/etc")]
    # These aren't links: a file, a folder, one with too much in it for a path, and two without a target.
    none = ("a", b"/etc"), ("b/", b"/etc", UNIX), ("c", b"d" * 4096, UNIX), ("d", b"", UNIX), ("e", b"\0/", UNIX)
    assert given(zipped(*none)) == []
    assert given(zipped(("c", b"d" * 4095, UNIX))) == [("c", "d" * 4095)]


def test_windows_links_in_a_zip():
    """7-Zip keeps those of Windows as they are there."""
    data = zipped(("a", reparse("..\\b", shown="c"), POINT, 0), ("g", reparse("", shown="h"), POINT, 0),
                  ("d", reparse("\\??\\C:\\e", 0xA0000003, "C:\\e"), POINT | 16, 0),
                  ("f", struct.pack("<IHHI", 0xA000001D, 8, 0, 2) + b"/etc", POINT, 0))
    assert given(data) == [("a", "..\\b", "file"), ("g", "h", "file"), ("d", "\\??\\C:\\e", "file"), ("f", "/etc", "file")]
    whole = reparse("..\\b")
    for data in *(whole[:n] for n in range(20)), reparse("b", 0x80000013), b"/etc/passwd":
        assert given(zipped(("a", data, POINT, 0))) == []
    assert given(zipped(("a", whole, 0x21, 0))) == []           # a file that has this in it

    # Windows itself puts what it shows first.
    one, two = "\\??\\C:\\x".encode("utf-16-le"), "C:\\x".encode("utf-16-le")
    for tag, more in (0xA000000C, bytes(4)), (0xA0000003, b""):
        for size, target in (len(one), "\\??\\C:\\x"), (0, "C:\\x"):
            places = struct.pack("<HHHH", len(two), size, 0, len(two))
            data = struct.pack("<IHH", tag, 8 + len(more + two + one), 0) + places + more + two + one
            assert links.made("a", POINT, data) == Link("a", target, file=True)

    # 7-Zip takes a link that is as long as this for a file.
    size = len(reparse("..\\b"))
    for shown, out in ((4095 - size) // 2, [("a", "..\\b", "file")]), ((4096 - size) // 2, []):
        assert given(zipped(("a", reparse("..\\b", shown="s" * shown), POINT, 0))) == out


@pytest.mark.parametrize("size", [4091, 4092, 70_000, 2_000_000])
def test_a_link_with_much_behind_its_target(size):
    """Windows' own tar, unzip and others still make a link of it. 7-Zip makes a file of what has 4,096 bytes or more."""
    body = b"/etc" + b"\0" * (size - 4)
    file = ["file"] * (size > 4095)
    for data, kind in (zipped(("x", body, UNIX), ("a.txt", TEXT)), "zip"), (stored_7z(("x", body, UNIX | FLAG)), "7z"):
        assert given(data, kind) == [("x", "/etc", *file)]
        assert members(data, kind)[0].data == body
    # A target can take more bytes than letters. No system takes one of 4,096 letters.
    long, zeros = "\u00fc" * 4095, "\0" * size
    for target, out in (long, 1), (long + zeros, 1), (long + "\u00fc", 0), ("d" * 4096 + zeros, 0):
        assert given(zipped(("x", target.encode(), UNIX))) == [("x", target.rstrip("\0"), "file")] * out


def test_a_link_whose_contents_cannot_be_read():
    assert links.made("a", UNIX, None) is None and links.made("a", POINT, None) is None


def test_links_in_a_damaged_zip():
    """Python's zipfile doesn't open these, and 7-Zip does."""
    for system, more in (3, ()), (0, ("file",)):
        data = zipped(("x", b"/etc", UNIX, system), ("x/a", TEXT))
        at = data.rfind(b"PK\5\6")
        assert given(data[:at + 12] + struct.pack("<I", 1) + data[at + 16:]) == [("x", "/etc", *more)]


def test_a_zip_with_a_link_out_of_the_folder(scanner, tmp_path):
    """7-Zip up to version 24.09 took such a target for one in the folder (CVE-2025-11001)."""
    rep = scan(scanner, tmp_path, zipped(("x", b"C:\\Users\\Public", UNIX), ("x/a.txt", TEXT)), "a.zip")
    assert rep.verdict == "suspicious" and found(rep) == {THROUGH: 4}
    rep = scan(scanner, tmp_path, zipped(("x", b"C:\\Users\\Public\\a.txt", UNIX), ("x", TEXT)), "a.zip")
    assert rep.verdict == "suspicious" and found(rep) == {THROUGH: 4}
    assert found(scan(scanner, tmp_path, zipped(("x", b"\\\\host\\a", UNIX), ("a", TEXT)), "a.zip")) == {REMOTE: 3}
    rep = scan(scanner, tmp_path, zipped(("x", b"/etc", UNIX), ("a/b.js", b"c.txt", UNIX), ("a/c.txt", X)), "a.zip")
    assert rep.verdict == "clean" and found(rep) == {}
    assert [c.path.split("!")[1] for c in rep.children] == ["x", "a/b.js", "a/c.txt", "a/b.js"]


@pytest.mark.parametrize("data", [
    zipped(("a.txt", X), ("b.js", b"a.txt", UNIX)), rar5(file5("a.txt", X), link5("b.js", 1, "a.txt")),
    tar(entry("a.txt", X), link("b.js", "a.txt"))], ids=["zip", "rar", "tar"])
def test_links_in_an_archive_behind_something_else(scanner, tmp_path, data):
    for front in b"", b"some harmless text\r\n" * 30:
        rep = scan(scanner, tmp_path, front + data, "a.dat")
        found = [c.path.split("!")[1] for c in rep.children if "front" not in c.path]
        assert found in (["a.txt", "b.js"], ["a.txt", "b.js", "b.js"])      # the link of a zip is a file, too
        assert rep.children[-1].size == len(X)


def test_a_file_with_the_name_of_a_link(scanner, tmp_path):
    rep = scan(scanner, tmp_path, zipped(("a.txt", b"c.txt", UNIX), ("a.txt", X), ("b.js", b"a.txt", UNIX)), "a.zip")
    assert [(c.path.split("!")[1], c.size) for c in rep.children] == [("a.txt", 5), ("a.txt", 12), ("b.js", 5), ("b.js", 12)]


def test_an_archive_with_a_second_name(tmp_path):
    """It is no deeper in there than under its own name."""
    data = tar(entry("a.txt", zipped(("c.txt", TEXT))), link("b.jar", "a.txt"))
    for depth, inside in (1, []), (2, ["c.txt"]):
        s = Scanner(YaraEngine(community=False), own_hashes=frozenset(), limits=Limits(max_depth=depth))
        rep = scan(s, tmp_path, data)
        assert [(c.path.split("!")[1], [g.path.split("!")[2] for g in c.children]) for c in rep.children] == [
            ("a.txt", inside), ("b.jar", inside)]


# ---------------------------------------------------------------- other archives

needs_libarchive = pytest.mark.skipif(not libarchive.available("7z"), reason="libarchive not found")
FLAG = 0x8000               # what 7-Zip sets if the attributes have a Unix mode as well


@needs_libarchive
def test_links_in_a_7z():
    data = stored_7z(("a.txt", TEXT, FILE | FLAG), ("x", b"/etc", UNIX | FLAG), ("y", "\u00fc".encode(), UNIX | FLAG))
    assert given(data, "7z") == [("x", "/etc"), ("y", "\u00fc")]
    assert [(m.name, m.data) for m in members(data, "7z")][0] == ("a.txt", TEXT)


@needs_libarchive
def test_which_file_in_a_7z_is_the_link():
    data = stored_7z(("d", None, 16), ("x", b"/etc", UNIX | FLAG), ("empty", b"", FILE), ("x", TEXT, FILE | FLAG),
                     ("y", TEXT, 0x20), ("d/e", None, 16), ("x", b"/usr", UNIX), ("", b"/a", UNIX), ("z\ud800", b"/b", UNIX))
    assert [(m.data, m.link and m.link.target) for m in members(data, "7z")] == [
        (b"/etc", "/etc"), (b"", None), (TEXT, None), (TEXT, None), (b"/usr", "/usr"), (b"/a", "/a"), (b"/b", "/b")]


@needs_libarchive
def test_links_in_a_7z_that_only_7zip_sees():
    """It doesn't need the flag, and it knows the links of Windows. bsdtar takes these for files."""
    data = stored_7z(("x", b"/etc", UNIX), ("\u00fc", reparse("..\\b"), POINT), ("a", b"/etc", FILE), ("empty", b"", UNIX),
                     ("long", b"d" * 4096, UNIX), ("x", TEXT, FILE), ("x", b"/usr", UNIX | FLAG))
    assert given(data, "7z") == [("x", "/etc", "file"), ("\u00fc", "..\\b", "file"), ("x", "/usr")]
    assert [m.data for m in members(data, "7z") if m.name == "x"] == [b"/etc", TEXT, b"/usr"]


@needs_libarchive
@pytest.mark.parametrize("solid", [True, False])
def test_links_in_a_7z_with_a_packed_header(solid):
    """Its header is compressed with LZMA, as 7-Zip does it."""
    py7zr = pytest.importorskip("py7zr")
    buf = io.BytesIO()
    for n, names in enumerate([("x", "x/a.txt", "\u00fc")] if solid else [("x",), ("x/a.txt",), ("\u00fc",)]):
        buf.seek(0)
        with py7zr.SevenZipFile(buf, "a" if n else "w") as z:
            for name in names:
                z.writestr(b"/etc", name)
            for file in z.header.files_info.files:
                file["attributes"] = {"x": UNIX | FLAG, "x/a.txt": FILE}.get(file["filename"], UNIX)
    data = buf.getvalue()
    assert given(data, "7z") == [("x", "/etc"), ("\u00fc", "/etc", "file")]


@needs_libarchive
def test_a_7z_with_a_link_out_of_the_folder(scanner, tmp_path):
    for more in 0, FLAG:
        data = stored_7z(("x", b"C:\\Users\\Public", UNIX | more), ("x/a.txt", TEXT, 0x20))
        rep = scan(scanner, tmp_path, data, "a.7z")
        assert rep.verdict == "suspicious" and found(rep) == {THROUGH: 4} and not rep.partly_scanned


@needs_libarchive
def test_links_in_a_disk_image():
    pycdlib = pytest.importorskip("pycdlib")
    iso = pycdlib.PyCdlib()
    iso.new(rock_ridge="1.09", interchange_level=3)
    iso.add_fp(io.BytesIO(TEXT), len(TEXT), "/A.TXT;1", rr_name="a.txt")
    iso.add_symlink("/X.;1", "x", "/etc/passwd")
    iso.add_hard_link(iso_old_path="/A.TXT;1", iso_new_path="/B.JS;1", rr_name="b.js")
    buf = io.BytesIO()
    iso.write_fp(buf)
    links = given(buf.getvalue(), "iso")
    assert ("x", "/etc/passwd") in links and len(links) == 2
    assert {*links} & {("a.txt", "b.js", "hard"), ("b.js", "a.txt", "hard")}


def test_links_in_rar_5():
    data = rar5(file5("a.txt", TEXT), link5("x", 1, "/etc"), link5("y", 2, "../b/\u00fc"), link5("z", 3, "/??/C:/Users"),
                link5("h", 4, "a.txt"), link5("c", 5, "a.txt"), link5("p", 1, "a.txt\0b"), link5("w", 1, "..\\b"),
                link5("n", 9, "/etc"), link5("m", 6, "/etc"), link5("o", 0, "/etc"), link5("e", 1, ""),
                file5("s", kind=3, extra=record(5, number(1) + number(0) + number(4) + b"/etc")),
                stream5("notes", TEXT, extra=record(5, number(1) + number(0) + number(4) + b"/etc")),
                link5("long", 1, "/etc\0" + "x" * 0xFFFA), link5("longer", 2, "/etc\0" + "x" * 0xFFFB))
    # WinRAR writes / for \\ in the links of Windows, and turns that around when it unpacks them.
    assert given(data, "rar") == [("x", "/etc"), ("y", "..\\b\\\u00fc"), ("z", "\\??\\C:\\Users"), ("h", "a.txt", "hard"),
                                  ("c", "a.txt", "copy"), ("p", "a.txt"), ("w", "..\\b"),
                                  ("long", "/etc"), ("longer", "\\etc", "file")]        # a file for WinRAR, a link for 7-Zip


def test_links_in_rar_5_with_contents():
    """Programs make a file of it if they don't know that kind of link."""
    for kind, how in (1, ()), (3, ()), (4, ("hard",)), (5, ("copy",)):
        data = rar5(file5("x", TEXT, extra=record(5, number(kind) + number(0) + number(1) + b"b")))
        assert given(data, "rar") == [("x", "b", *how, "file")] and members(data, "rar")[0].data == TEXT


def test_a_link_with_several_targets_in_rar_5():
    """WinRAR goes by the last one, and 7-Zip by the first."""
    def to(kind: int, target: bytes) -> bytes:
        return record(5, number(kind) + number(0) + number(len(target)) + target)
    data = rar5(file5("x", extra=to(1, b"a") + to(4, b"b") + to(3, b"c") + to(2, b"")))
    assert given(data, "rar") == [("x", "a"), ("x", "c")]
    assert given(rar5(file5("x", extra=to(1, b"a") + to(1, b"b") + to(1, b"a"))), "rar") == [("x", "a")]
    long = to(1, b"c\0" + b"x" * 0x10000)       # WinRAR passes over it
    assert given(rar5(file5("x", extra=to(1, b"a") + to(1, b"b") + long)), "rar") == [("x", "a"), ("x", "b")]
    assert given(rar5(file5("x", extra=long + to(1, b"b") + to(1, b"a"))), "rar") == [("x", "c", "file"), ("x", "a")]


def test_links_in_rar_3():
    """The target is what is in it. Programs don't unpack that even if it is marked as compressed."""
    def links3(target: bytes, host: int = 3, mode: int = 0xA1FF, **kw) -> list:
        return given(rar3(file3("x", target, host=host, mode=mode, **kw), file3("a.txt", TEXT)), "rar", "packed" not in kw)
    for kw in {}, {"packed": b"/etc", "method": 3}, {"crc": 5}:
        assert links3(b"/etc\0more" if not kw else b"/etc", **kw) == [("x", "/etc")], kw
    assert links3(b"/" * 4095) == links3(b"/" * 4095 + b"\0" * 70_000) == [("x", "/" * 4095)]
    for host in 4, 5:                       # those of a Mac or BeOS are links for bsdtar, and files for WinRAR
        assert links3(b"/etc", host) == [("x", "/etc", "file")]
    for kw in {"host": 2}, {"host": 0}, {"mode": 0x81A4}, {"mode": 0x61FF}, {"flags": 4}:
        assert links3(b"/etc", **kw) == [], kw
    assert links3(b"") == links3(b"/" * 4096) == links3(b"\0/etc") == []


@pytest.mark.parametrize("data", [
    rar5(link5("x", 2, "..\\..\\etc"), file5("x/a.txt", TEXT)),
    rar5(link5("x", 1, "C:\\Users"), file5("x", TEXT)),
    rar5(link5("x", 3, "/etc"), link5("x/b", 5, "a.txt"), file5("a.txt", TEXT)),
    rar3(file3("x", b"..\\..\\etc", host=3, mode=0xA1FF), file3("x/a.txt", TEXT))])
def test_a_rar_with_a_link_out_of_the_folder(scanner, tmp_path, data):
    """UnRAR up to version 6.11 made / of \\ in a target after it had checked it (CVE-2022-30333)."""
    rep = scan(scanner, tmp_path, data, "a.rar")
    assert rep.verdict == "suspicious" and found(rep) == {THROUGH: 4} and not rep.partly_scanned


def test_a_link_that_only_winrar_makes(scanner, tmp_path):
    """It goes by the copies of the headers that RAR 5 archives have at their end."""
    blocks = [link5("x", 1, "docs"), file5("x/a.txt", TEXT)]
    data = quick_open(blocks, {0: link5("x", 1, "/etc").head, 1: blocks[1].head})
    assert sorted(given(data, "rar")) == [("x", "/etc"), ("x", "docs")]
    shown = "RAR archive that shows other files in WinRAR than in other programs"
    assert found(scan(scanner, tmp_path, data, "a.rar")) == {THROUGH: 4, shown: 4}


def test_a_link_to_what_is_only_a_link_for_some_programs(scanner, tmp_path):
    """Others make a script of it."""
    data = zipped(("x", X, UNIX, 0), ("b.js", b"x", UNIX))
    rep = scan(scanner, tmp_path, data, "a.zip")
    assert [(c.path.split("!")[1], c.size) for c in rep.children] == [("x", len(X)), ("b.js", 1), ("b.js", len(X))]


def test_what_winrar_writes_through_a_link(scanner, tmp_path):
    """The second one is a link as well for bsdtar, but WinRAR makes a file of it: in /etc."""
    data = rar3(file3("x", b"/etc/a.sh", host=3, mode=0xA1FF), file3("x", TEXT, host=5, mode=0xA1FF))
    assert found(scan(scanner, tmp_path, data, "a.rar")) == {THROUGH: 4}


def test_copies_in_rar_5(scanner, tmp_path):
    """A file that is there twice is kept once. The other one is as good as a link."""
    data = rar5(file5("a.txt", X), link5("b.js", 5, "a.txt"), link5("c.txt", 5, "../a.txt"), link5("d.js", 4, "a.txt"))
    rep = scan(scanner, tmp_path, data, "a.rar")
    assert [c.path.split("!")[1] for c in rep.children] == ["a.txt", "b.js"] and found(rep) == {} and rep.unscanned == []


def test_links_in_a_cpio_archive():
    def file(name: bytes, data: bytes, mode: int) -> bytes:
        fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0]
        head = b"070701" + b"".join(b"%08X" % n for n in fields) + name + b"\0"
        return head + bytes(-len(head) % 4) + data + bytes(-len(data) % 4)

    data = file(b"a.txt", TEXT, 0o100644) + file(b"./x", b"/etc", 0o120777) + file(b"y", b"d" * 5000, 0o120777)
    data += file(b"d", b"", 0o040755) + file(b"z.txt", TEXT, 0o100644) + file(b"TRAILER!!!", b"", 0)
    assert given(data, "cpio") == [("x", "/etc")]
    assert [m.name for m in members(data, "cpio")] == ["a.txt", "x", "y", "z.txt"]


def test_links_in_a_mac_package(scanner, tmp_path):
    data = build_xar({"a.txt": TEXT, "x": "/etc", "d/y": "../a.txt", "d/e": "", "x/b.txt": TEXT})
    assert given(data, "xar") == [("x", "/etc"), ("d/y", "../a.txt")]
    assert [m.name for m in members(data, "xar")] == ["a.txt", "x", "d/y", "x/b.txt"]
    full = build_xar({"x": TEXT}, types={"x": 'symlink</type><link type="broken">/etc</link><type>symlink'})
    assert given(full, "xar") == [("x", "/etc")]
    assert [m.data for m in members(full, "xar")] == [None, TEXT]       # 7-Zip has a file
    rep = scan(scanner, tmp_path, data, "a.xar")
    assert rep.verdict == "suspicious" and found(rep) == {THROUGH: 4} and not rep.partly_scanned


# ---------------------------------------------------------------- limits

def test_links_that_take_long():
    """Each of these was slow, or gave too much to do, with a simpler way to follow them."""
    deep = "/".join("a" * 30000)
    chain = [(f"l{i}", f"l{i + 1}/../l{i + 1}") for i in range(60)]
    many = [(f"d{i}/x", "../" * 50 + "a") for i in range(10000)]
    fans = [(name, target) for name in "abcdefghijkl" for target in "abcdefghijkl"]
    long = "\u00e4" * 60000
    for some, names, bad in (
            ([(deep, "..")], [deep + "/x"] * 100, 0), (chain, ["l0/x"] * 1000, 0), (chain[::-1], ["l0/x"], 0),
            ([*chain, ("l60", "/")], ["l0/x"], 1), ([("l60", "/"), *chain[::-1]], ["l0/x"], 1),
            (many, [f"d{i}/x/y" for i in range(10000)], 1), (fans, ["a/x"] * 1000, 0), ([*fans, ("l", "..")], ["a/x"], 1),
            ([("a", "b/" * 10000 + "a")], ["a/x"] * 1000, 0), ([("a", "../" * 30000)] * 100, ["a/x"] * 100, 1),
            ([("a", "a"), ("a", "a/b"), ("a", "a/c"), ("b", "..")], ["a/x", "b/x"], 1),
            ([("a", "b/x"), ("b", "a/y")], ["a/x", "b/x"], 0),
            ([(f"a{i}", "\ufdfa" * 60000) for i in range(300)], [], 0),
            ([("x", long), (long, "/")], [f"x/{i}" for i in range(10000)], 1),
            ([("x", f"a{i}") for i in range(3000)], ["x/a"], 0)):
        t = time.perf_counter()
        assert judge(some, names) == ({THROUGH: 4} if bad else {})
        assert time.perf_counter() - t < 4


def test_what_can_be_said_all_the_same():
    """The files are looked at even if it takes too much to find out where all links lead."""
    some = [("x", f"a{i}") for i in range(1000)] + [(f"b{i}", "x") for i in range(2500)]
    assert judge([("y", "/etc"), *some], ["y/a"]) == {TANGLED: 4, THROUGH: 4}
    assert names([*some, ("c.js", "a.txt")], ["a.txt"]) == {"a.txt": ["c.js"]}
    # 10,000 links of one name that are files for some programs
    t = time.perf_counter()
    many = [both("x", f"a{i}") for i in range(9999)]
    assert judge([*many, both("x", "/etc")]) == {TANGLED: 4, THROUGH: 4}
    assert time.perf_counter() - t < 4


def test_many_hard_links_out_of_the_folder():
    t = time.perf_counter()
    assert judge([(f"a{i}", f"/etc/{i}", True) for i in range(20000)]) == {HARD: 4}
    assert time.perf_counter() - t < 4


def test_links_that_lead_everywhere():
    """No program makes such an archive."""
    some = [("/".join("x" * (n + 1)), target) for n in range(20) for target in "abc"]
    many = [("x", f"a{i}") for i in range(1000)]
    for some, names, count in (some, [], 60), (many, [f"x/{i}" for i in range(3000)], 1000), (
            [*many[:300], ("x/a/b", "c")], ["x" + "/a/.." * 10000 + "/b"], 301), ([("a", "../" * 3_000_000)], [], 1), (
            [("a/" * 400_000 + "b", "c")], [], 1), ([*many, *((f"b{i}", "x") for i in range(1200))], [], 2200):
        t = time.perf_counter()
        assert judge(some, names) == {TANGLED: 4} and detail(some, names) == f"{count:,} link{'s' * (count > 1)}"
        assert time.perf_counter() - t < 8
