"""Objects embedded in Office documents and RTF: packaged files and Equation Editor data."""
import struct

import pytest

from zscan import oleobjects
from zscan.archives import Budget, Limits
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

import object_samples
from samples import (EQUATION_CLSID, Storage, benign_pe, build_cfb, build_msg, build_ooxml, build_ppt,
                     equation_native, equation_object, make_zip, ole1_object, ole10_native, package_object, rels,
                     rtf_object)

SCRIPT = b'WScript.Echo "a harmless test script"\r\n'
TEXT = b"Meeting notes: nothing to see here.\r\n"
RUNS = "Document carries a file that runs code"
FONT_EXPLOIT = "Equation Editor exploit (CVE-2017-11882, CVE-2018-0802)"
MATRIX_EXPLOIT = "Equation Editor exploit (CVE-2018-0798)"
BIG_MATRIX = "Equation Editor object with an oversized matrix"
EQUATION = "Equation Editor object"


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def scan(scanner, tmp_path, data, name):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def opened(data, kind="ole", **limits):
    """(the Objects, [(member name, its bytes or the note on it)])."""
    objects = oleobjects.Objects(data, kind)
    got = [(m.name, m.data if m.data is not None else m.note) for m in objects.members(Budget(Limits(**limits)))]
    return objects, got


def titles(findings) -> dict:
    return {f.title: f for f in findings}


def node(rep, suffix: str):
    found = [n for n in rep.iter_tree() if n.path.endswith(suffix)]
    assert len(found) == 1, [n.path for n in rep.iter_tree()]
    return found[0]


def doc(*objects, **streams) -> bytes:
    """A Word 97-2003 file with objects under ObjectPool."""
    tree = {"WordDocument": b"\xec\xa5" + bytes(510), "1Table": bytes(512)}
    tree["ObjectPool"] = {f"_{1572084892 + i}": o for i, o in enumerate(objects)}
    tree.update(streams)
    return build_cfb(tree)


def object_file(storage: Storage) -> bytes:
    """An OLE file whose root is the object, as Office 2007 and later keep it (oleObject1.bin)."""
    return build_cfb(dict(storage), root_clsid=storage.clsid)


# ---------------------------------------------------------------- MTEF (Equation Editor data)

HEADER = bytes([3, 1, 1, 3, 10])        # MTEF 3, Windows, Equation Editor 3.10
FULL, LINE, END = b"\x0a", b"\x01", b"\x00"


def mtef(*records: bytes) -> bytes:
    return HEADER + b"".join(records)


def char(c: str, tag: int = 0x02) -> bytes:
    return bytes([tag, 0x83]) + struct.pack("<H", ord(c))


# Every kind of record, with nudges, line spacing and rulers, EMBELL records as the specification
# gives them (2 bytes) and font names Windows has.
RICH = mtef(
    b"\x09\x65\x0c\x00",                            # SIZE: 101, then a point size
    b"\x09\x64\x01\x0c\x00",                        # SIZE: 100, a size and a change
    b"\x09\x02\x05",                                # SIZE: a size and a change
    FULL,
    b"\x08\x83\x01Times New Roman\x00",             # FONT
    b"\x08\x86\x00Symbol\x00",
    b"\x61\x10\x00\x07\x02\x00\x10\x00\x01\x20\x00",     # LINE with line spacing and a 2-stop ruler
    b"\x82\x01\x02\x83\x61\x00",                    # CHAR with a nudge
    b"\x82\x80\x80\x10\x00\x20\x00\x83\x62\x00",    # CHAR with a long nudge
    b"\x83\x01\x01\x0f\x00\x00",                    # TMPL with a nudge
    b"\x0b", b"\x11",                               # SUB, an empty LINE
    LINE, char("2", 0x12), END,                     # a LINE holding an automatic CHAR
    END,
    b"\x24\x02\x01\x07\x00",                        # PILE with a ruler without stops
    LINE, char("x"), char("y", 0x22),               # a CHAR with embellishments
    b"\x06\x02", b"\x86\x01\x01\x03",               # EMBELL, EMBELL with a nudge
    END, END, END,
    b"\x85\x01\x02\x00\x00\x00\x02\x02\x00\x00",    # MATRIX with a nudge: 2 x 2
    LINE, char("a"), END, LINE, char("b"), END, LINE, char("c"), END, LINE, char("d"), END,
    END,
    b"\x07\x01\x00\x10\x00",                        # RULER
    b"\x0c", b"\x0d", b"\x0e",                      # SUB2, SYM, SUBSYM
    END,
    END)


@pytest.mark.parametrize("formula", sorted(object_samples.MTEF))
def test_libreoffice_equations_are_followed_to_their_end(formula):
    got = oleobjects.check_mtef(object_samples.MTEF[formula])
    assert (got.trouble, got.font) == ("", 0)
    assert got.matrix == (3 if "matrix" in formula else 0)


def test_both_ways_of_writing_an_embellishment_are_well_formed():
    libreoffice = object_samples.MTEF["vec v + dot x + ddot y + hat z + tilde w + overline{abc}"]
    assert oleobjects._walk(libreoffice, 2).trouble and not oleobjects._walk(libreoffice, 3).trouble
    assert not oleobjects._walk(RICH, 2).trouble and oleobjects._walk(RICH, 3).trouble
    for data in (libreoffice, RICH):
        assert oleobjects.check_mtef(data).trouble == ""


def test_a_reading_that_drifts_can_see_records_that_are_not_there():
    """A dot then a prime over x, in the specification's layout (06 02, 06 05): read with 3-byte
    embellishments, the prime turns into a matrix of 43 rows. The reading that is well formed wins."""
    data = mtef(FULL, LINE, char("x", 0x22), b"\x06\x02", b"\x06\x05", END, char("+"), char("y"), END, END)
    assert oleobjects._walk(data, 3).matrix == 43
    got = oleobjects.check_mtef(data)
    assert (got.trouble, got.matrix) == ("", 0)


def test_exploit_after_a_libreoffice_style_embellishment():
    """When neither reading reaches the end, fonts and matrices come from the one that got further:
    here the 2-byte reading stops at the extra END that a 3-byte embellishment leaves it."""
    data = mtef(FULL, LINE, char("v", 0x22), b"\x06\x0b\x00", END, END,
                LINE, b"\x08\x5a\x5a" + b"A" * 48 + b"\x00", b"\xff" * 16)
    assert oleobjects._walk(data, 2).font == 0
    objects, _ = opened(object_file(equation_object(data)))
    assert FONT_EXPLOIT in titles(objects.found)


def test_every_kind_of_record_is_followed():
    got = oleobjects.check_mtef(RICH)
    assert (got.trouble, got.font, got.matrix, got.reached) == ("", 15, 2, len(RICH) - 1)


def test_matrix_partition_lines():
    """Lines between a matrix's rows and between its columns: 2 bits for each of n + 1 lines, so 4 rows
    take 2 bytes. (Zero bytes would hide a wrong length, as they read as END records.)"""
    cells = (LINE + char("x") + END) * 16
    lines = b"\x55\x01"                             # 5 solid lines
    got = oleobjects.check_mtef(mtef(FULL, LINE, bytes([5, 0, 0, 0, 4, 4]) + lines + lines, cells, END, END, END))
    assert (got.trouble, got.matrix) == ("", 4)


@pytest.mark.parametrize("data, trouble", [
    (mtef(FULL, LINE, char("a")), "the data ends inside a list of records"),
    (RICH[:60], "a record runs past the end of the data"),
    (RICH[:-1] + b"\x02", "a record runs past the end of the data"),
    (object_samples.MTEF["a^2 + b^2 = c^2"] + b"\x0a", "more data after the end"),
    (mtef(FULL, LINE, b"\x0f", END), "a record of an unknown kind"),
    (mtef(LINE, b"\x08\x83\x00" + b"x" * 10), "a record runs past the end of the data"),
    (mtef(b"\x61\x10\x00\x02\x00", END, END), "a record runs past the end of the data"),
    (mtef(FULL * 100_001), "too many records"),
], ids=["open-list", "cut", "cut-in-char", "after-end", "unknown", "name-without-nul", "not-a-ruler", "many"])
def test_data_that_is_not_an_equation(data, trouble):
    assert oleobjects.check_mtef(data).trouble == trouble


def test_zeros_after_the_end_are_padding():
    assert oleobjects.check_mtef(RICH + bytes(7)).trouble == ""


def test_other_format_versions_are_not_walked():
    for version in (2, 5):
        got = oleobjects.check_mtef(bytes([version]) + RICH[1:])
        assert not got.checked and got.version == version


def test_equation_native_header_gives_the_length():
    stream = equation_native(RICH) + b"\xff" * 10          # what follows cbObject is not read
    assert oleobjects.equation_data(stream, header=True) == RICH
    long = struct.pack("<HIHI", 28, 0x00020000, 0, 10_000) + bytes(16) + RICH
    assert oleobjects.equation_data(long, header=True) == RICH        # cbObject past the end: all of it
    assert oleobjects.equation_data(stream[:20], header=True) == b""
    assert oleobjects.equation_data(stream) == RICH                  # found by its first bytes
    assert oleobjects.equation_data(RICH) == RICH


# Exploit-shaped data, inert: what the exploits put after the overflowing record (code and the
# address to return to) is replaced by filler.
FONT_POC = mtef(FULL, LINE, b"\x08\x5a\x5a" + b"A" * 48 + b"\x00", b"\xff" * 16)
MATRIX_POC = mtef(FULL, b"\x05\x00\x00\x00\xff\xff" + bytes(64) + bytes(64), b"\xff" * 16)


def test_overlong_font_name():
    objects, _ = opened(object_file(equation_object(FONT_POC)))
    f = titles(objects.found)[FONT_EXPLOIT]
    assert f.severity == 5 and f.group == oleobjects.EQUATION
    assert f.detail.startswith("Equation Native: a font name of 48 bytes")


@pytest.mark.parametrize("length, flagged", [(31, False), (32, True)])
def test_font_names_windows_allows(length, flagged):
    objects, _ = opened(object_file(equation_object(mtef(FULL, LINE, b"\x08\x83\x00" + b"F" * length + b"\0",
                                                         END, END))))
    assert (FONT_EXPLOIT in titles(objects.found)) is flagged
    assert (EQUATION in titles(objects.found)) is not flagged


def test_matrix_overflow():
    objects, _ = opened(doc(equation_object(MATRIX_POC)))
    f = titles(objects.found)[MATRIX_EXPLOIT]
    assert f.severity == 5 and "255 rows or columns" in f.detail and f.detail.startswith("ObjectPool/_1572084892/")


@pytest.mark.parametrize("rows, cols, expect", [(31, 31, EQUATION), (32, 1, BIG_MATRIX), (1, 32, BIG_MATRIX)])
def test_oversized_matrix_that_is_otherwise_well_formed(rows, cols, expect):
    def lines(n):
        return bytes(((n + 1) * 2 + 7) // 8)
    data = mtef(FULL, LINE, bytes([5, 0, 0, 0, rows, cols]) + lines(rows) + lines(cols), END, END, END)
    objects, _ = opened(doc(equation_object(data)))
    assert list(titles(objects.found)) == [expect]
    assert titles(objects.found)[expect].severity == (4 if expect == BIG_MATRIX else 1)


def test_equation_in_an_ole10native_stream():
    """As in a CVE-2018-0798 sample: the MTEF data, its size first, in the object's \\x01Ole10Native stream."""
    obj = Storage({"\x01Ole10Native": struct.pack("<I", len(MATRIX_POC)) + MATRIX_POC}, clsid=EQUATION_CLSID)
    objects, got = opened(doc(obj))
    assert got == [] and MATRIX_EXPLOIT in titles(objects.found)


def test_clean_and_broken_equations_are_information():
    broken = equation_object(object_samples.MTEF["a^2 + b^2 = c^2"][:30])
    old = equation_object(bytes([2]) + RICH[1:])
    objects, _ = opened(doc(equation_object(RICH), broken, old))
    f = titles(objects.found)[EQUATION]
    assert f.severity == 1
    assert f.detail == ("3 objects, no exploit shapes found; the data of 1 could not be followed to its end; "
                        "1 in another format version, not checked")


def test_mathtype_equations_are_left_alone():
    mathtype = Storage({"Equation Native": equation_native(bytes([5, 1, 0, 6, 9]) + b"\x0a" * 50)},
                       clsid=bytes.fromhex("03ce020000000000c000000000000046"))
    objects, _ = opened(doc(mathtype))
    assert objects.found == [] and objects.equations == []


def test_equation_editor_in_the_real_libreoffice_workbook(scanner, tmp_path):
    objects, got = opened(object_samples.FILES["formula.xls"])
    assert got == [] and titles(objects.found)[EQUATION].detail == "1 object, no exploit shapes found"
    rep = scan(scanner, tmp_path, object_samples.FILES["formula.xls"], "formula.xls")
    assert rep.verdict == "clean" and EQUATION in titles(rep.findings)


# ---------------------------------------------------------------- packaged files

def test_packaged_file_layout():
    got = oleobjects.packaged(ole10_native("notes.txt", TEXT))
    assert (got.label, got.data) == ("notes.txt", TEXT)
    assert got.source == "C:\\Users\\me\\Desktop\\notes.txt"
    assert got.temp == "C:\\Users\\me\\AppData\\Local\\Temp\\notes.txt"
    assert got.names == ["notes.txt"]
    unsized = oleobjects.packaged(ole10_native("notes.txt", TEXT, sized=False), sized=False)
    assert unsized == got


def test_packaged_file_unicode_names():
    """Office 2007 and later add Unicode copies of the names; the label in the code page is lossy."""
    got = oleobjects.packaged(ole10_native("Résumé 履歴書.txt", TEXT, wide=True))
    assert got.label == "Résumé 履歴書.txt" and got.names == ["Résumé 履歴書.txt"]
    plain = oleobjects.packaged(ole10_native("Résumé 履歴書.txt", TEXT))
    assert plain.label == "Résumé ???.txt"


def test_packaged_file_names_in_order():
    got = oleobjects.packaged(ole10_native("Invoice.pdf", SCRIPT, temp="Invoice.pdf.js"))
    assert got.names == ["Invoice.pdf", "Invoice.pdf.js"]


def test_control_characters_are_dropped_from_names():
    """Names go into the report: a terminal escape or a line break in one stays out of it."""
    got = oleobjects.packaged(ole10_native("\x1b[2Jnotes\r\n.txt\x7f", TEXT))
    assert got.names == ["[2Jnotes.txt"]


@pytest.mark.parametrize("damage", ["cut", "size", "no-nul", "name-length", "empty"])
def test_damaged_packaged_file(damage):
    raw = ole10_native("notes.txt", TEXT)
    if damage == "cut":
        raw = raw[:len(raw) - 5]
    elif damage == "size":
        at = raw.index(TEXT) - 4
        raw = raw[:at] + struct.pack("<I", len(TEXT) + 1) + raw[at + 4:]
    elif damage == "no-nul":
        raw = raw[:6] + b"x" * 40_000
    elif damage == "name-length":
        at = raw.index(b"\0\0\x03\0") + 4
        raw = raw[:at] + struct.pack("<I", 1 << 20) + raw[at + 4:]
    else:
        raw = b""
    assert oleobjects.packaged(raw) is None


def test_packaged_script_in_a_word_document(scanner, tmp_path):
    data = doc(package_object("script.js", SCRIPT))
    objects, got = opened(data)
    assert got == [("ObjectPool/_1572084892/script.js", SCRIPT)]
    f = titles(objects.found)[RUNS]
    assert f.severity == 4 and f.group == oleobjects.EMBEDDED
    assert f.detail == "script.js, which runs code when opened; double-clicking its icon opens it"
    rep = scan(scanner, tmp_path, data, "minutes.doc")
    assert rep.verdict == "suspicious" and RUNS in titles(rep.findings)
    assert node(rep, "!ObjectPool/_1572084892/script.js").file_type in ("text", "script")


def test_packaged_text_is_scanned_without_a_finding():
    objects, got = opened(doc(package_object("notes.txt", TEXT)))
    assert got == [("ObjectPool/_1572084892/notes.txt", TEXT)] and objects.found == []


def test_program_under_a_document_name():
    objects, _ = opened(doc(package_object("report.pdf", benign_pe())))
    f = titles(objects.found)[RUNS]
    assert f.detail == "report.pdf, which is a program or installer; double-clicking its icon opens it"


def test_name_it_is_saved_under():
    objects, _ = opened(doc(package_object("Invoice.pdf", SCRIPT, temp="Invoice.pdf.js")))
    found = titles(objects.found)
    assert found[RUNS].detail.startswith("Invoice.pdf (saved as Invoice.pdf.js), which runs code when opened")
    assert found["Program disguised with a document extension"].detail == "Invoice.pdf.js"


@pytest.mark.parametrize("label, title, severity", [
    ("portal.url", "Document carries a risky file", 3),
    ("disk.iso", "Document carries a risky file", 3),
    ("login.html", "Document carries a web page", 2),
    ("tool.exe", RUNS, 4),
    ("setup.msi", RUNS, 4),
    ("start.lnk", RUNS, 4),
])
def test_how_risky_a_packaged_file_is(label, title, severity):
    objects, _ = opened(doc(package_object(label, b"[InternetShortcut]\r\n")))
    assert [(f.title, f.severity) for f in objects.found] == [(title, severity)]


def test_several_packaged_programs_count_once(scanner, tmp_path):
    data = doc(package_object("a.js", SCRIPT), package_object("b.vbs", SCRIPT), package_object("c.hta", SCRIPT))
    rep = scan(scanner, tmp_path, data, "three.doc")
    assert [f.title for f in rep.findings].count(RUNS) == 3
    assert rep.score == 35


def test_packaged_file_in_an_excel_workbook():
    data = build_cfb({"Workbook": bytes(600), "MBD0009CF7B": package_object("run.bat", SCRIPT)})
    objects, got = opened(data)
    assert got == [("MBD0009CF7B/run.bat", SCRIPT)] and RUNS in titles(objects.found)


def test_packaged_file_in_an_office_2007_document(scanner, tmp_path):
    docx = build_ooxml({"word/document.xml": b"<w:document/>",
                        "word/embeddings/oleObject1.bin": object_file(package_object("script.js", SCRIPT))})
    rep = scan(scanner, tmp_path, docx, "minutes.docx")
    assert rep.verdict == "suspicious"
    inner = node(rep, "!word/embeddings/oleObject1.bin")
    assert RUNS in titles(inner.findings)
    assert node(rep, "!word/embeddings/oleObject1.bin!script.js").path


@pytest.mark.parametrize("compress", [True, False])
def test_packaged_file_in_a_powerpoint_file(scanner, tmp_path, compress):
    data = build_ppt([object_file(package_object("show.js", SCRIPT))], compress=compress)
    objects, got = opened(data)
    assert [n for n, _ in got] == ["Object 1"] and got[0][1][:8] == oleobjects.OLE_MAGIC
    rep = scan(scanner, tmp_path, data, "slides.ppt")
    assert rep.verdict == "suspicious"
    assert RUNS in titles(node(rep, "slides.ppt!Object 1").findings)
    assert node(rep, "!Object 1!show.js").path


def test_powerpoint_object_that_does_not_unpack():
    records = struct.pack("<HHI", 0x10, 0x1011, 12) + struct.pack("<I", 99) + b"not zlib"
    objects, got = opened(build_cfb({"PowerPoint Document": records}))
    assert got == [] and objects.notes == ["PowerPoint object at 0: too large or damaged, not scanned"]


def test_powerpoint_record_running_past_the_end():
    records = build_ppt([object_file(package_object("show.js", SCRIPT))], compress=False)
    stream = struct.pack("<HHI", 0, 0x1011, 1 << 30) + oleobjects.OLE_MAGIC
    objects, got = opened(build_cfb({"PowerPoint Document": stream}))
    assert got == [("Object 1", oleobjects.OLE_MAGIC)]
    assert opened(records)[1][0][0] == "Object 1"


def test_embedded_office_document_and_pdf(scanner, tmp_path):
    inner = build_ooxml({"word/document.xml": b"<w:document/>",
                         "word/_rels/settings.xml.rels": rels(("attachedTemplate", "https://203.0.113.7/t.dotm", True))})
    pdf = b"%PDF-1.4\n1 0 obj << >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n"
    data = doc(Storage({"Package": inner}), Storage({"CONTENTS": pdf}), Storage({"CONTENTS": b"\x01\x02chart data"}),
               Storage({"Package": b"not a zip"}))
    objects, got = opened(data)
    assert got == [("ObjectPool/_1572084892/Package", inner), ("ObjectPool/_1572084893/CONTENTS", pdf)]
    rep = scan(scanner, tmp_path, data, "report.doc")
    assert "Document fetches a remote attachedtemplate when opened" in titles(node(rep, "/Package").findings)


def test_other_ole1_data_is_not_taken_for_a_package():
    """A Paint picture converted from OLE 1.0 keeps its data the same way, the size first."""
    bmp = b"BM" + struct.pack("<I", 70) + bytes(64)
    pbrush = Storage({"\x01Ole10Native": struct.pack("<I", len(bmp)) + bmp},
                     clsid=bytes.fromhex("0a00030000000000c000000000000046"))
    assert opened(doc(pbrush))[1] == []
    unnamed = Storage({"\x01Ole10Native": ole10_native("run.cmd", SCRIPT)})      # no class: read as a package
    assert opened(doc(unnamed))[1] == [("ObjectPool/_1572084892/run.cmd", SCRIPT)]


def test_real_libreoffice_documents_carry_their_packaged_file(scanner, tmp_path):
    expect = {"package.doc": "ObjectPool/_2147483647/notes.txt", "package.xls": "MBD7D0F7630/notes.txt"}
    for name in ("package.doc", "package.xls"):
        _, got = opened(object_samples.FILES[name])
        assert got == [(expect[name], object_samples.PACKAGED_TEXT)]
    _, got = opened(object_samples.FILES["package.ppt"])
    assert [n for n, _ in got] == ["Object 1"]
    assert opened(got[0][1])[1] == [("notes.txt", object_samples.PACKAGED_TEXT)]
    for name in object_samples.FILES:
        rep = scan(scanner, tmp_path, object_samples.FILES[name], name)
        assert rep.verdict == "clean", (name, rep.findings)
        if name.startswith("package"):
            assert node(rep, "notes.txt").hashes["sha256"]


def test_outlook_item_objects_are_left_to_the_mail_check(scanner, tmp_path):
    data = build_msg(attachments=[("Package", {"\x01Ole10Native": ole10_native("run.bat", SCRIPT)})])
    rep = scan(scanner, tmp_path, data, "message.msg")
    assert [n.path.rsplit("!", 1)[-1] for n in rep.iter_tree() if n.path.endswith("run.bat")] == ["run.bat"]
    assert RUNS not in titles(rep.findings)


# ---------------------------------------------------------------- RTF

def rtf_package(label: str, data: bytes, **kw) -> bytes:
    return rtf_object(ole1_object("Package", ole10_native(label, data, sized=False)), "Package", **kw)


def test_packaged_file_in_rtf(scanner, tmp_path):
    data = rtf_package("script.js", SCRIPT)
    objects, got = opened(data, "rtf")
    assert got == [("Object 1/script.js", SCRIPT)] and RUNS in titles(objects.found)
    rep = scan(scanner, tmp_path, data, "letter.rtf")
    assert rep.verdict == "suspicious" and RUNS in titles(rep.findings)


def test_rtf_object_data_written_to_mislead():
    """Word reads only the hex digits of an \\objdata: whitespace, control words and groups in between
    don't count, and \\binN gives N raw bytes."""
    obj = ole1_object("Package", ole10_native("script.js", SCRIPT, sized=False))
    digits = obj.hex()
    junk = (digits[:10] + " \r\n\t" + digits[10:20] + "\\fake12 " + digits[20:30] + "{\\*\\abc deadbeef}"
            + digits[30:40] + "\\'41" + digits[40:41] + "xyz" + digits[41:60]).encode()
    raw = bytes.fromhex(digits[60:100])
    tail = b"\\bin" + str(len(raw)).encode() + b" " + raw + digits[100:].encode()
    data = b"{\\rtf1{\\object\\objemb{\\*\\objdata " + junk + tail + b"}}}"
    assert opened(data, "rtf")[1] == [("Object 1/script.js", SCRIPT)]


def test_rtf_objdata_parameter_is_not_data():
    obj = ole1_object("Package", ole10_native("notes.txt", TEXT, sized=False))
    assert opened(rtf_object(obj, extra=b"0"), "rtf")[1] == [("Object 1/notes.txt", TEXT)]
    assert opened(rtf_object(obj, extra=b" 0"), "rtf")[1] == []       # a digit too many: nothing lines up


def test_rtf_objects_of_other_classes():
    picture = ole1_object("PBrush", b"BM" + bytes(40))
    linked = ole1_object("Package", ole10_native("run.js", SCRIPT, sized=False), fmt=1)    # a link carries no file
    _, got = opened(rtf_object(picture) + rtf_object(linked), "rtf")
    assert got == [("Object 1", b"BM" + bytes(40))]


def test_rtf_equation_exploit(scanner, tmp_path):
    """The usual CVE-2017-11882 document: an RTF object of class Equation.3 whose data is an OLE file."""
    cfb = object_file(equation_object(FONT_POC))
    data = rtf_object(ole1_object("Equation.3", cfb), "Equation.3")
    rep = scan(scanner, tmp_path, data, "order.rtf")
    assert rep.verdict == "malicious"
    assert FONT_EXPLOIT in titles(node(rep, "order.rtf!Object 1").findings)
    assert "RTF with an Equation Editor object" in titles(rep.findings)


def test_rtf_equation_data_without_an_ole_file():
    for native in (MATRIX_POC, equation_native(MATRIX_POC)):
        objects, got = opened(rtf_object(ole1_object("EQUATION.3", native)), "rtf")
        assert got == [] and titles(objects.found)[MATRIX_EXPLOIT].detail.startswith("Object 1 (EQUATION.3): ")


def test_rtf_object_cut_short_or_odd():
    obj = ole1_object("Package", ole10_native("notes.txt", TEXT, sized=False))
    for data in (b"{\\rtf1{\\object{\\*\\objdata " + obj.hex().encode()[:-30],      # the file ends inside it
                 b"{\\rtf1{\\object{\\*\\objdata " + obj.hex().encode() + b"7}}}",      # an odd digit at the end
                 b"{\\rtf1{\\object{\\*\\objdata 0105}}}"):
        objects, got = opened(data, "rtf")
        assert objects.found == []
    assert opened(b"{\\rtf1{\\object{\\*\\objdata " + obj.hex().encode() + b"7}}}", "rtf")[1] == [
        ("Object 1/notes.txt", TEXT)]


# ---------------------------------------------------------------- limits

def test_too_many_objects():
    one = rtf_object(ole1_object("PBrush", b"BM"))
    objects, got = opened(one * (oleobjects.MAX_OBJECTS + 3), "rtf")
    assert len(got) == oleobjects.MAX_OBJECTS
    assert objects.notes == [f"more than {oleobjects.MAX_OBJECTS} embedded objects: the rest were not checked"]


def test_size_budget_used_up(scanner, tmp_path):
    data = doc(package_object("big.js", SCRIPT * 40))
    objects, got = opened(data, max_total_bytes=100)
    assert got == [("ObjectPool/_1572084892/big.js", "embedded object too large or size budget used up, not scanned")]
    small = Scanner(YaraEngine(community=False), own_hashes=frozenset(), limits=Limits(max_total_bytes=100))
    rep = scan(small, tmp_path, data, "big.doc")
    assert rep.unscanned == ["ObjectPool/_1572084892/big.js: embedded object too large or size budget used up, "
                             "not scanned"]
    assert RUNS in titles(rep.findings)


def test_stream_too_large_to_read():
    objects, got = opened(doc(package_object("big.js", SCRIPT * 40)), max_member_bytes=500)
    assert got == []
    assert objects.notes == ["ObjectPool/_1572084892/\x01Ole10Native: embedded object too large, not checked"]


def test_rtf_object_too_broken_up(monkeypatch):
    monkeypatch.setattr(oleobjects, "MAX_TOKENS", 50)
    obj = ole1_object("Package", ole10_native("notes.txt", TEXT, sized=False))
    spaced = " ".join(obj.hex()).encode()
    objects, got = opened(b"{\\rtf1{\\object{\\*\\objdata " + spaced + b"}}}", "rtf")
    assert got == [] and objects.notes == ["Object 1: object data too large or too broken up, not fully read"]


def test_only_objects_that_carry_files_count_as_nesting(tmp_path):
    """A packaged file is part of the document, so it is scanned even at the deepest level; an OLE
    file among the objects is a level of nesting, as in archives."""
    shallow = Scanner(YaraEngine(community=False), own_hashes=frozenset(), limits=Limits(max_depth=0))
    rep = scan(shallow, tmp_path, doc(package_object("script.js", SCRIPT)), "minutes.doc")
    assert node(rep, "!ObjectPool/_1572084892/script.js").file_type in ("text", "script")
    rep = scan(shallow, tmp_path, build_ppt([object_file(package_object("show.js", SCRIPT))]), "slides.ppt")
    assert "Archive nested too deep, not unpacked" in titles(rep.findings)
    assert [n.path for n in rep.iter_tree()] == [rep.path]


def test_objects_checked_without_unpacking(tmp_path):
    shallow = Scanner(YaraEngine(community=False), own_hashes=frozenset(), unpack=False)
    p = tmp_path / "minutes.doc"
    p.write_bytes(doc(package_object("script.js", SCRIPT), equation_object(FONT_POC)))
    rep = shallow.scan_file(p)
    assert {RUNS, FONT_EXPLOIT} <= set(titles(rep.findings)) and rep.children == [] and rep.unscanned == []


def test_damaged_ole_file_has_no_objects():
    assert opened(oleobjects.OLE_MAGIC + bytes(600))[1] == []
    assert opened(make_zip({"a.txt": b"x"}), "ole")[1] == []
