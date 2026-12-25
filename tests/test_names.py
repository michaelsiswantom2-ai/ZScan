"""File names that say something else than what the file is: in archives and on disk. The programs here
are the usual harmless skeletons, and the scripts only say hello."""
import hashlib
import time

import pytest

from zscan import names, signature
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import benign_pe, build_cab, build_elf, build_lnk, build_macho, make_tar, make_zip

CLIMBS = "Member name climbs out of the folder it unpacks to"
ABSOLUTE = "Member name is an absolute path"
WINRAR = "Decoy name with a program behind a space (WinRAR CVE-2023-38831)"
PUSHED = "Real file ending pushed out of sight"
DISGUISED = "Program disguised with a document extension"
LINK = "Shortcut disguised with a document extension"
STREAM = "Program hidden in an NTFS stream of another file"
REVERSED = "Name reversed by a right-to-left override character"
POSES = "Program with the name of a document or picture"
SHORTCUT = "Shortcut with the name of a document starts a program"
ALSO = "Script that is another kind of file as well"

BRAILLE = "Books_A0UJKO.pdf" + "\u2800" * 26 + ".hta"       # the name from CVE-2024-43461's zero-day attacks
PE = benign_pe()
HELLO = b"#!/bin/sh\necho hello\n"


# ------------------------------------------------------------ in archives

@pytest.mark.parametrize("name, title, severity", [
    ("../../evil.sh", CLIMBS, 4),
    ("a/.. /.. /evil.sh", CLIMBS, 4),
    ("C:\\Users\\Public\\Start Menu\\Programs\\Startup\\x.exe", CLIMBS, 4),
    ("c:/temp/x.txt", CLIMBS, 4),
    ("\\\\server\\share\\x.txt", CLIMBS, 4),
    ("decoy.pdf:..\\..\\AppData\\Roaming\\x.lnk", CLIMBS, 4),
    ("decoy.pdf:..\\x.lnk", CLIMBS, 4),
    ("a/..", CLIMBS, 4),
    ("/etc/cron.d/job", ABSOLUTE, 3),
    ("\\Windows\\win.ini", ABSOLUTE, 3),
    ("Invoice.pdf .cmd", WINRAR, 4),
    ("strategy.dat /strategy.dat .cmd", WINRAR, 4),     # the exploit needs a folder with the decoy's name
    ("mail\\strategy.dat \\strategy.dat .cmd", WINRAR, 4),
    ("strategy.dat //strategy.dat .cmd", WINRAR, 4),
    (BRAILLE, PUSHED, 4),
    ("docs/Invoice.pdf" + " " * 30 + ".exe", PUSHED, 4),
    ("Invoice" + " " * 30 + ".exe", PUSHED, 4),
    ("Invoice" + "\u2800" * 30 + ".exe", PUSHED, 4),
    ("Invoice.pdf\u3164.exe", PUSHED, 4),
    ("Invoice.pdf\u200b.exe", PUSHED, 4),
    ("Invoice.pdf" + "_" * 40 + ".exe", PUSHED, 4),
    ("Invoice.pdf-----.scr", PUSHED, 4),
    ("Invoice.pdf_ _.exe", PUSHED, 4),
    ("Invoice.pdf_.exe", DISGUISED, 3),
    ("photos/beach.jpg.exe", DISGUISED, 3),
    ("PreviewReport.DOC.exe", DISGUISED, 3),
    ("order.xlsm.msc", DISGUISED, 3),
    ("letter.pdf.desktop", DISGUISED, 3),
    ("report.pdf.exe. ", DISGUISED, 3),                 # Windows drops the dot and the space
    ("Invoice.pdf.lnk", LINK, 3),                       # Windows never shows the ending of these
    ("photo_2023-12-29.jpg.url", LINK, 3),
    ("photo_2023-12-29.jpg .url", PUSHED, 4),
    ("Statement.docx.library-ms", LINK, 3),
    ("readme.txt:update.exe", STREAM, 3),
    ("ab:update.exe", STREAM, 3),
    ("C:readme.txt:update.exe", CLIMBS, 4),
    ("invoice\u202efdp.exe", REVERSED, 4),
    ("March 25 \u202excod.scr", REVERSED, 4),
    ("photo_high_re\u202egnp.js", REVERSED, 4),
    ("\u202enotes.txt", REVERSED, 3),
])
def test_tricks_in_archives(name, title, severity):
    assert (severity, title) in [(s, t) for s, t, _ in names.tricks([name])]


@pytest.mark.parametrize("name", [BRAILLE, "Invoice.pdf .cmd", "photos/beach.jpg.exe", "invoice\u202efdp.exe",
                                  "C:update.exe"])
def test_one_trick_is_reported_once(name):
    assert len(names.tricks([name])) == 1


@pytest.mark.parametrize("name", [
    "word/document.xml", "pkg-1.0/setup.py", "./data/file.txt", "jquery.min.js", "archive.tar.gz", "a..b/c",
    "a/...", "a/..b", "a../b",
    "Screenshot from 2024-01-01 12-00-00.png", "logs/12:00:00.log", "app.vshost.exe", "setup v2 .txt",
    "structG____.js", "________.exe", "A page from the web      .url", "article.url",
    "Setup v1.2 .exe", "Dr.Web .exe", "I \u2764\ufe0f.exe", "\u0642\u0627\u0626\u0645\u0629\u200f.exe",
    "bin/r.out.png.exe", "bin\\r.out.png.exe", "plugins/org.example.report.pdf.jar", "lib/Newtonsoft.Json.dll",
    "lib/Contoso.Pdf.dll", "soffice.odt.desktop",
    "desktop/chess:chess.desktop",                      # not on Windows, so not a stream (Ubuntu has 3,259)
    "report.pdf", "exe", ".exe", "pdf.exe", "", "/",
])
def test_ordinary_names_in_archives(name):
    assert [t for _, t, _ in names.tricks([name]) if t != ABSOLUTE] == []


def test_software_packages_name_scripts_after_what_they_make():
    package = [f"package/lib/{n}.js" for n in range(20)]
    assert names.tricks([*package, "package/test/test.pdf.js", "package/tools/build.zip.bat"]) == []
    for mail in (["Invoice/Invoice.pdf.js"], ["photos.zip.vbs"], [*package, "Invoice.pdf.js"]):
        assert [t for _, t, _ in names.tricks(mail)] == [DISGUISED]
    # and Windows makes shortcuts to recent documents, which are in many backups
    backup = [f"Me/Documents/{n}.txt" for n in range(20)]
    assert names.tricks([*backup, "Me/Recent/Invoice.pdf.lnk", "Me/Desktop/Some article.pdf.url"]) == []
    # a program's name is meant for people in any archive
    assert [t for _, t, _ in names.tricks([*package, "package/lib/photos.zip.exe"])] == [DISGUISED]


def test_what_the_report_says():
    assert names.tricks([BRAILLE]) == [(4, PUSHED, "Books_A0UJKO.pdf[26 blanks].hta")]
    assert names.tricks(["Invoice.pdf" + "_" * 40 + ".exe"]) == [(4, PUSHED, "Invoice.pdf[40 fill characters].exe")]
    assert names.tricks(["a.pdf.exe", "b.doc.scr", "c.txt"]) == [(3, DISGUISED, "2 members, e.g. a.pdf.exe")]
    assert names.tricks([BRAILLE, BRAILLE]) == [(4, PUSHED, "2 members, e.g. Books_A0UJKO.pdf[26 blanks].hta")]
    [(_, _, shown)] = names.tricks(["photos/" + "x" * 1000 + ".jpg.exe"])
    assert len(shown) < 200 and shown.startswith("photos/x") and shown.endswith("x.jpg.exe")
    # the strongest of the two decides
    assert names.tricks(["\u202ea.txt", "b\u202efdp.exe"]) == [(4, REVERSED, "2 members, e.g. \u202ea.txt")]


@pytest.mark.parametrize("piece", ["a:", "...:", ".a", " ", "\u2800", ".pdf ", ".pdf", "../", "a\\", "\u202e", ":.exe"])
def test_long_names_take_no_time(piece):
    """A zip can hold names of 64 KB. Matching those with patterns took half a minute for each."""
    name = piece * (60_000 // len(piece))
    start = time.perf_counter()
    names.tricks([name, name + ".txt", name + ".exe"])
    names.on_disk(name + ".exe", "pe", PE)
    assert time.perf_counter() - start < 1


# ------------------------------------------------------------ on disk

@pytest.fixture(scope="module")
def scanner():
    s = Scanner(YaraEngine(community=False))
    s.own_hashes = frozenset()
    return s


def scan(scanner, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def named(rep) -> dict:
    return {f.title: f.severity for f in rep.findings if f.source == "name"}


@pytest.mark.parametrize("name, data, title, severity", [
    ("Evil.txt.exe", PE, DISGUISED, 3),
    ("PreviewReport.DOC.exe", PE, DISGUISED, 3),
    ("Invoice.Pdf.exe", PE, DISGUISED, 3),
    ("holiday.mp4.scr", PE, DISGUISED, 3),
    ("photos.zip.exe", PE, DISGUISED, 3),
    ("LOVE-LETTER-FOR-YOU.TXT.vbs", b'MsgBox "hello"\r\n', DISGUISED, 3),
    ("Invoice.pdf.js", b'WScript.Echo("hello");\r\n', DISGUISED, 3),
    ("Invoice.pdf.js", b'var shell = new ActiveXObject("WScript.Shell");\r\n'.replace(b"WScript", b"Example"), DISGUISED, 3),
    ("Invoice.pdf .exe", PE, PUSHED, 4),
    ("Invoice" + " " * 60 + ".exe", PE, PUSHED, 4),
    ("Invoice.pdf" + "_" * 60 + ".exe", PE, PUSHED, 4),
    ("Invoice.pdf_.exe", PE, DISGUISED, 3),
    (BRAILLE, b"<p>hello</p>\r\n", PUSHED, 4),
    ("March 25 \u202excod.scr", PE, REVERSED, 4),
    ("notes\u202etxt.sh", HELLO, REVERSED, 3),
])
def test_tricks_on_disk(scanner, tmp_path, name, data, title, severity):
    rep = scan(scanner, tmp_path, name, data)
    assert named(rep) == {title: severity} and rep.verdict == "suspicious"


@pytest.mark.parametrize("name, data", [
    ("setup.exe", PE), ("Setup v1.2 .exe", PE), ("report.pdf", b"%PDF-1.4\n"), ("Contoso.Pdf.dll", PE),
    # Software named in dotted words: GRASS GIS, .NET, Java, a maths library, LibreOffice.
    ("r.out.png.exe", PE), ("Contoso.Reports.Pdf.exe", PE), ("org.example.pdf.jar", make_zip({"a.txt": b"a"})),
    ("test.pdf.js", b"module.exports = 1;\n"), ("soffice.odt.desktop", b"[Desktop Entry]\nName=Writer\n"),
    ("build.zip.bat", b"tar -cf build.zip .\r\n"), ("________.exe", PE),
    ("Some article.pdf.url", b"[InternetShortcut]\r\nURL=https://example.com/article.pdf\r\n"),
    # Named like a program, but Windows would not run it.
    ("www.mp3.com", b"visited 3 times\n"), ("report.pdf.exe", b"a note about report.pdf.exe\n"),
])
def test_ordinary_names_on_disk(scanner, tmp_path, name, data):
    assert named(scan(scanner, tmp_path, name, data)) == {}


def test_a_valid_signature_excuses_a_double_ending_only(scanner, tmp_path, monkeypatch):
    signed = signature.Signature(signature.VALID, "embedded", "Example Ltd")
    monkeypatch.setattr(signature, "check", lambda path: signed)
    rep = scan(scanner, tmp_path, "photos.zip.exe", PE)
    assert named(rep) == {DISGUISED: 3} and rep.verdict == "clean"
    assert scan(scanner, tmp_path, "photo\u202egpj.exe", PE).verdict == "suspicious"
    assert scan(scanner, tmp_path, "photo.jpg   .exe", PE).verdict == "suspicious"


def test_zscans_own_files_may_have_any_name(tmp_path):
    own = Scanner(YaraEngine(community=False), own_hashes=[hashlib.sha256(b"hello").hexdigest()])
    rep = scan(own, tmp_path, "Invoice.pdf.vbs", b"hello")
    assert rep.skipped and rep.findings == []


# ------------------------------------------------------------ programs under other names

@pytest.mark.parametrize("name, data, what", [
    ("photo.jpg", PE, "Windows program"), ("Report.PDF", PE, "Windows program"), ("notes.txt", PE, "Windows program"),
    ("logo.png", build_elf(), "Linux program"), ("song.mp3", build_macho(), "Mac program"),
    ("logo.gif", HELLO, "script"),
])
def test_a_program_with_the_name_of_a_document_or_picture(scanner, tmp_path, name, data, what):
    rep = scan(scanner, tmp_path, name, data)
    assert named(rep) == {POSES: 3} and rep.verdict == "suspicious"
    [detail] = [f.detail for f in rep.findings if f.title == POSES]
    assert detail == f"{what} named .{name.rpartition('.')[2].lower()}"
    inside = scan(scanner, tmp_path, "all.zip", make_zip({f"img/{name}": data, "readme.txt": b"hello"}))
    [member] = [c for c in inside.children if c.path.endswith(name)]
    assert named(member) == {POSES: 3} and inside.verdict == "suspicious"


@pytest.mark.parametrize("name, data", [
    ("setup.exe", PE), ("library.dll", PE), ("firmware.bin", PE), ("tool", build_elf()), ("jpg", PE),
    ("install.txt", HELLO), ("page.html", HELLO), ("run.sh", HELLO),        # text is text
    ("photo.jpg", b"\xff\xd8\xff\xe0\0\x10JFIF\0\x01"), ("photo.png", b"MZ is where Mainz cars come from"),
])
def test_names_that_fit_their_files(scanner, tmp_path, name, data):
    assert named(scan(scanner, tmp_path, name, data)) == {}


# A cabinet with a line for cmd.exe behind its header, as in the .cmd files of ModiLoader (December 2024)
UNPACKS_ITSELF = build_cab({"x.exe": PE}, b'\r\ncls && extrac32 /y "%~f0" "%tmp%\\x.exe" && start "" "%tmp%\\x.exe"\r\n')
PNG = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\1\0\0\0\1\x08\0\0\0\0:~\x9bU\0\0\0\0IEND\xaeB`\x82"


@pytest.mark.parametrize("name, data, what", [
    ("PO_1234.cmd", UNPACKS_ITSELF, "cab"), ("run.BAT", make_zip({"a.txt": b"hello"}), "zip"), ("a.hta", PNG, "png"),
    ("a.bat", make_tar({"a.txt": b"hello"}), "tar"), ("a.cmd", PE, "Windows program"),
    ("a.hta", b"%PDF-1.4\n%%EOF\n", "pdf")])
def test_a_script_that_is_another_kind_of_file_too(scanner, tmp_path, name, data, what):
    """cmd.exe and mshta pass over what makes no sense to them and run the rest of a file."""
    rep = scan(scanner, tmp_path, name, data)
    assert named(rep) == {ALSO: 3} and rep.verdict == "suspicious"
    assert [f.detail for f in rep.findings if f.title == ALSO] == [f"{what} named .{name.rpartition('.')[2].lower()}"]


@pytest.mark.parametrize("name, data", [
    ("a.bat", b"@echo off\r\n"), ("a.cmd", b"@rem \xe9t\xe9\r\n"), ("a.hta", b"<html></html>"), ("a.bat", b""),
    ("a.bat", b"#!/bin/sh\n"), ("a.js", make_zip({"a.txt": b"hello"})), ("bat", PE)])
def test_scripts_that_are_nothing_else(scanner, tmp_path, name, data):
    assert named(scan(scanner, tmp_path, name, data)) == {}


def test_a_batch_file_that_unpacks_itself(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "PO_1234.cmd", UNPACKS_ITSELF)
    assert {f.title: f.severity for f in rep.findings}["Batch file that unpacks a cabinet from itself"] == 4
    assert [c.path.rpartition("!")[2] for c in rep.children] == ["x.exe"]
    # Under the name of a cabinet these are only bytes that nothing reads.
    assert [f.title for f in scan(scanner, tmp_path, "PO_1234.cab", UNPACKS_ITSELF).findings if f.severity > 1] == []


def test_a_signed_program_may_have_an_odd_name(scanner, tmp_path, monkeypatch):
    signed = signature.Signature(signature.VALID, "embedded", "Example Ltd")
    monkeypatch.setattr(signature, "check", lambda path: signed)
    assert scan(scanner, tmp_path, "table.txt", PE).verdict == "clean"


# ------------------------------------------------------------ shortcuts

CMD = r"C:\Windows\System32\cmd.exe"


@pytest.mark.parametrize("name, target, args, found", [
    ("Invoice.pdf.lnk", CMD, "", True),
    ("Invoice.pdf.lnk", r"C:\Users\me\Downloads\Invoice\data.exe", "", True),
    ("Invoice.PDF.LNK", r"..\_\run.vbs", "", True),
    # Windows' own list of recent files, shortcuts installers make to a manual, and plain ones.
    ("Invoice.pdf.lnk", r"C:\Users\me\Documents\Invoice.pdf", "", False),
    ("Invoice.pdf.lnk", r"C:\Users\me\Desktop\Invoice.pdf.lnk", "", False),
    ("ReadMe.txt.lnk", r"C:\Windows\notepad.exe", r"C:\Tool\ReadMe.txt", False),
    ("Manual.pdf.lnk", r"C:\Program Files (x86)\Reader\Reader.exe", r"C:\Tool\Manual.pdf", False),
    ("Command Prompt.lnk", CMD, "", False),
    ("Data.lnk", r"C:\Users\me\Downloads\data.exe", "", False),
])
def test_shortcuts_with_the_name_of_a_document(scanner, tmp_path, name, target, args, found):
    rep = scan(scanner, tmp_path, name, build_lnk(target, args))
    hits = [f for f in rep.findings if f.title == SHORTCUT]
    assert len(hits) == found
    if found:
        assert hits[0].severity == 3 and target in hits[0].detail and rep.verdict == "suspicious"


def test_names_that_a_double_click_opens_with_winrar():
    for name in ("a.rar", "A.RAR", "a.part1.rar", "a.tar.gz", "a.r00", "a.z99", "a.001", "a.zip. ", "x.zip!b.7z"):
        assert names.for_winrar(name), name
    for name in ("rar", "a.rar.bak", "a.rarely", "a.00", "a.0012", "a.r1", "a.q00", "a.pack", "x.rar!b", "", "."):
        assert not names.for_winrar(name), name
