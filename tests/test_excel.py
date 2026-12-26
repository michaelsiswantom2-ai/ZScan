"""Excel workbooks, old and new: Excel 4.0 macros and DDE links (excel.py)."""
import struct
import time

import pytest

from zscan import dde, documents, excel, officecrypt
from zscan.dde import OFFICE_LINK, OTHER_LINK, RUNS_COMMAND as RUNS
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from odd_zips import DAMAGED
from samples import (biff12_record, biff_link, biff_record, biff_workbook, build_cfb, build_ooxml, build_workbook, content_types,
                     encrypt_workbook, make_zip, wide_string, xlsb_link, xlsx_link)

SHEETS = "Workbook contains Excel 4.0 (XLM) macro sheets"
HIDDEN = "Excel 4.0 macro sheet is hidden"
OPENS = "Excel 4.0 macros run when the workbook opens (Auto_Open)"
CLOSES = "Excel 4.0 macros run when the workbook closes (Auto_Close)"
CALLS = "Excel 4.0 macros call programs, DLLs or downloads"
PADDED = "Document is padded past what can be checked"
FORMATS = ["xlsx", "xlsm", "xlsb", "xls", "xls5"]
SHEET = ("Sheet1", 0, "worksheet")
LINK = [("cmd", "/c calc.exe")]
XLSX_LINK = "application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml"
XLSB_LINK = "application/vnd.ms-excel.externalLink"


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def scan(scanner, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def found(data) -> dict:
    """What the workbook checks say about a workbook."""
    findings = excel.xls_findings(data) if data.startswith(b"\xd0\xcf") else documents.ooxml_findings(data)
    titles = [f.title for f in findings]
    assert len(set(titles)) == len(titles)          # each thing is said once
    return {f.title: f for f in findings}


def xls(stream: bytes, name="Workbook") -> bytes:
    return build_cfb({name: stream.ljust(4096, b"\0")})


# ---------------------------------------------------------------- the same workbook in each format

@pytest.mark.parametrize("ext", FORMATS)
def test_dde_links_in_every_format(scanner, tmp_path, ext):
    rep = scan(scanner, tmp_path, "a." + ext[:4].rstrip("5"), build_workbook(ext, links=[("MT4", "BID"), *LINK]))
    f = {f.title: f for f in rep.findings if f.group == dde.GROUP}
    assert {t: x.severity for t, x in f.items()} == {RUNS: 5, OTHER_LINK: 1} and rep.verdict == "malicious"
    assert f[RUNS].detail == "cmd /c calc.exe"
    data = r"C:\data\[book.xlsx]Sheet1"
    clean = scan(scanner, tmp_path, "b." + ext[:4].rstrip("5"), build_workbook(ext, links=[("Excel", data)]))
    assert clean.verdict == "clean" and [f.title for f in clean.findings if f.severity == 1 and f.group == dde.GROUP] == [OFFICE_LINK]


@pytest.mark.parametrize("ext", FORMATS)
def test_macro_sheets_in_every_format(scanner, tmp_path, ext):
    sheets = [SHEET, ("Macro1", 2, "macrosheet"), ("Macro2", 1, "intlmacrosheet")]
    rep = scan(scanner, tmp_path, "a." + ext[:4].rstrip("5"), build_workbook(ext, sheets, ["Auto_Open", "Auto_Close", "Rates"]))
    f = {f.title: f for f in rep.findings if f.group == documents.MACRO}
    assert {t: x.severity for t, x in f.items()} == {SHEETS: 3, HIDDEN: 4, OPENS: 4, CLOSES: 4} and rep.verdict == "suspicious"
    assert f[SHEETS].detail == "Macro1 (very hidden), Macro2 (hidden)" and f[HIDDEN].detail.startswith("Macro1, Macro2: ")
    assert set(found(build_workbook(ext, [("Macro1", 0, "macrosheet")]))) == {SHEETS}
    plain = scan(scanner, tmp_path, "b." + ext[:4].rstrip("5"), build_workbook(ext, [SHEET, ("Old", 2, "worksheet")], ["Auto_Open"]))
    assert plain.verdict == "clean" and not [f for f in plain.findings if f.group == documents.MACRO]


@pytest.mark.parametrize("ext", FORMATS)
@pytest.mark.parametrize("name, title", [
    ("auto_open", OPENS), ("AUTO_OPEN_2", OPENS), ("Auto_Activate", OPENS.replace("Open)", "Activate)")), ("Auto_Close", CLOSES),
    ("Auto_Deactivate", CLOSES.replace("Close)", "Deactivate)")), ("Not_Auto_Open", None), ("Automatic", None),
])
def test_names_that_start_macros(ext, name, title):
    got = found(build_workbook(ext, [("Macro1", 0, "macrosheet")], [name]))
    assert set(got) == {SHEETS, title} - {None}


# ---------------------------------------------------------------- Office 2007 and later

def test_parts_are_found_by_what_they_are():
    """Excel goes by content types and relationships: the parts can be named anything."""
    link, other = xlsx_link("cmd", "/c calc.exe"), xlsx_link("MT4", "BID")
    assert RUNS in found(build_ooxml({"xl/a.xml": link}, {"xl/a.xml": XLSX_LINK}))
    assert RUNS in found(build_ooxml({"xl/externalLinks/a.xml": link}))                     # or by its place, when nothing says
    assert RUNS in found(build_ooxml({"b/a.dat": xlsb_link("cmd", "/c calc.exe")}, {"b/a.dat": XLSB_LINK}))
    parts = {"x/a.lnk1": other, "x/b.lnk1": link}
    assert RUNS in found(make_zip({"[Content_Types].xml": content_types({}, {"LNK1": XLSX_LINK}), **parts}))
    named = content_types({"x/b.lnk1": "application/xml"}, {"lnk1": XLSX_LINK})             # a part's own type counts
    assert set(found(make_zip({"[Content_Types].xml": named, **parts}))) == {OTHER_LINK}
    both = content_types({"x/b.lnk1": "application/xml", "X/B.lnk1": XLSX_LINK})             # and a list with two is believed twice
    assert set(found(make_zip({"[Content_Types].xml": both, **parts}))) == {RUNS}
    assert found(build_ooxml({"word/a.xml": link}, {"word/a.xml": "application/xml"})) == {}


def rename(data: bytes, names: dict) -> bytes:
    """A package with some of its parts renamed, wherever they are mentioned."""
    import io
    import zipfile
    out = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for n in z.namelist():
            body = z.read(n)
            for old, new in names.items():
                n, body = n.replace(old, new), body.replace(old.encode(), new.encode())
            out[n] = body
    return make_zip(out)


@pytest.mark.parametrize("ext", ["xlsm", "xlsb"])
def test_a_workbook_with_other_part_names(ext):
    data = build_workbook(ext, [SHEET, ("Macro1", 2, "macrosheet")], ["Auto_Open"], LINK)
    for names in ({"xl/": "p/"}, {"workbook": "w"}, {"macrosheets/": "m/"}, {"macrosheets/": "worksheets/m"},
                  {"xl/": "", "workbook": "book", "macrosheets/": "a/b/", "externalLinks/": ""},
                  {'Target="macrosheets/': 'Target="/xl/macrosheets/'}, {'Target="macrosheets/': 'Target="../xl/./macrosheets/'},
                  {"externalLinks/": "x/", ".externalLink": ".x", "macrosheets/": "y/", "excel.macrosheet": "excel.y"}):   # only related
        got = found(rename(data, names))
        assert {SHEETS, HIDDEN, OPENS, RUNS} == set(got), names
        assert got[SHEETS].detail == "Macro1 (very hidden)"


def test_a_macro_sheet_the_workbook_does_not_list():
    lost = rename(build_workbook("xlsm", [("Macro1", 2, "macrosheet")], ["Auto_Open"]), {'Target="macrosheets/': 'Target="nowhere/'})
    assert set(found(lost)) == {SHEETS, OPENS} and found(lost)[SHEETS].detail == "sheet1.xml (visible)"
    kind = "application/vnd.ms-excel.macrosheet"
    assert found(build_ooxml({"xl/x.bin": b""}, {"xl/x.bin": kind}))[SHEETS].detail == "x.bin (visible)"
    assert found(build_ooxml({"xl/x.xml": b""}, {"xl/x.xml": kind + "+xml"}))[SHEETS].detail == "x.xml (visible)"
    for folder in ("xl/macrosheets/", "xl/intlMacrosheets/"):
        assert found(build_ooxml({folder + "sheet1.bin": b""}))[SHEETS].detail == "sheet1.bin (visible)"
    index = "xl/macrosheets/binaryIndex1.bin"
    assert found(build_ooxml({index: b""}, {index: "application/vnd.ms-excel.binIndexMs"})) == {}


def test_xlsx_links_however_the_xml_is_written():
    for link in (xlsx_link("cmd", "/c calc.exe", "x"), xlsx_link("&#x63;md", "/c calc.exe"),
                 xlsx_link("cmd", "/c calc.exe").replace(b'"', b"'"), xlsx_link("cmd", "/c calc.exe").decode().encode("utf-16"),
                 *(xlsx_link("cmd", "/c calc.exe").replace(b"<ddeLink", start + b"<ddeLink") for start in (
                     b"<!-- > <ddeLink ddeService='x'/> -->", b"<![CDATA[ > <ddeLink ddeService='x'/> ]]>",
                     b"<?a > <ddeLink ddeService='x'/> ?>", b"<externalBook r:id='rId1'/>"))):
        got = found(build_ooxml({"a.xml": link}, {"a.xml": XLSX_LINK}))
        assert set(got) == {RUNS} and got[RUNS].detail == "cmd /c calc.exe"
    assert found(build_ooxml({"a.xml": b"<ddeLink ddeService='cmd'/>"}, {"a.xml": XLSX_LINK}))[RUNS].detail == "cmd"
    assert found(build_ooxml({"a.xml": b"<a><!-- " + xlsx_link("cmd", "/c calc.exe")}, {"a.xml": XLSX_LINK})) == {}


def test_links_to_workbooks_and_objects_are_not_dde():
    book = b'<externalLink xmlns="x"><externalBook r:id="rId1"><sheetNames><sheetName val="a|b"/></sheetNames></externalBook></externalLink>'
    ole = b'<externalLink xmlns="x"><oleLink r:id="rId1" progId="Word.Document.8"/></externalLink>'
    assert found(build_ooxml({"a.xml": book, "b.xml": ole}, dict.fromkeys(("a.xml", "b.xml"), XLSX_LINK))) == {}
    parts = {"a.bin": xlsb_link("rId1", "", kind=0), "b.bin": xlsb_link("rId1", "Word.Document.8", kind=2)}
    assert found(build_ooxml(parts, dict.fromkeys(parts, XLSB_LINK))) == {}


@pytest.mark.parametrize("ext", ["xlsm", "xlsb"])
def test_null_characters_in_a_link(ext):
    """No XML can hold them, but the records of an .xlsb can: they are skipped."""
    got = found(build_workbook(ext, links=[("c\0md", "/c\0 calc.exe") if ext == "xlsb" else LINK[0]]))
    assert got[RUNS].detail == "cmd /c calc.exe"


def test_what_macro_sheets_call():
    sheet = b'<xm:macrosheet xmlns:xm="x"><f>exec(&quot;calc.exe&quot;)</f><f>CALL("u","URLDownloadToFileA&#40;","J")</f></xm:macrosheet>'
    for data in (sheet, sheet.replace(b"&#40;", b"&#" + b"0" * 5000 + b"40;")):                  # more digits than Python reads
        got = found(build_ooxml({"xl/macrosheets/sheet1.xml": data}))
        assert got[CALLS].detail == "CALL, EXEC, URLDOWNLOADTOFILEA"


def test_big_link_parts():
    """What another workbook's cells held is kept in its link part, after the link, and can take many
    megabytes: only the start is read then."""
    cells = "".join(f'<cell r="A{i}"><v>{i * 7919}</v></cell>' for i in range(60_000)).encode()
    book = b'<externalLink xmlns="x"><externalBook r:id="rId1"><sheetDataSet>' + cells + b"</sheetDataSet></externalBook></externalLink>"
    parts = {f"xl/l{i}.xml": book for i in range(60)}
    assert found(build_ooxml(parts, dict.fromkeys(parts, XLSX_LINK))) == {}                 # 130 MB in all
    records = biff12_record(0x168, bytes(2) + wide_string("rId1") + wide_string(None)) + biff12_record(0x23, b"x" * 99) * 700_000
    assert found(build_ooxml({"a.bin": records}, {"a.bin": XLSB_LINK})) == {}


@pytest.mark.parametrize("start", [b"", b"<!-- <externalBook/>", b"<ddeLink "])
def test_links_after_padding(start):
    """In a link part, padding in front of the link is read past, and reported when it goes on too long."""
    def pad(size):
        body = xlsx_link("cmd", "/c calc.exe").replace(b"<ddeLink ", start + b" " * size + (b"--><ddeLink " if b"--" in start else b"" if start else b"<ddeLink "))
        return found(build_ooxml({"a.xml": body}, {"a.xml": XLSX_LINK}))
    assert set(pad(100_000)) == {RUNS} and set(pad(65 << 20)) == {PADDED}


def test_binary_links_after_padding():
    def pad(record, times):
        return found(build_ooxml({"a.bin": record * times + xlsb_link(*LINK[0])}, {"a.bin": XLSB_LINK}))
    assert set(pad(biff12_record(0x23), 50_000)) == {RUNS} and set(pad(biff12_record(0x23), excel.MAX_RECORDS)) == {PADDED}
    assert set(pad(biff12_record(0x0A, b"x" * 60), 5)) == {RUNS}                            # which looks like the start of XML
    service = "cmd" + " " * 40_000                                                          # the record is longer than what is read first
    assert set(found(build_ooxml({"a.bin": xlsb_link(service, "/c calc.exe")}, {"a.bin": XLSB_LINK}))) == {RUNS}


@pytest.mark.parametrize("body, shown", [
    (biff12_record(0x168, struct.pack("<H", 1) + wide_string("cmd") + wide_string("/c calc.exe")), "cmd /c calc.exe"),
    (b"\xe8\x82\x00", None), (b"\xe8", None), (b"", None),                                  # cut off
    (biff12_record(0x168, b"\1"), None), (biff12_record(0x168, b"\1\0" + b"\xff" * 4), None),
    (biff12_record(0x168, struct.pack("<H", 1) + wide_string("cmd") + struct.pack("<I", 999) + "/c x".encode("utf-16-le"))
     + biff12_record(0x24C, b"xxxx"), "cmd /c x"),
    (biff12_record(0x168, struct.pack("<H", 1) + wide_string("cmd") + struct.pack("<I", 2) + b"x\0\0\xd8"), "cmd x\ufffd"),
    (biff12_record(0x168, struct.pack("<H", 1) + wide_string(None) + wide_string("/c calc.exe")), None),
    (b"\xe8\x82" + xlsb_link("cmd", "/c calc.exe")[2:], "cmd /c calc.exe"),                 # a bit that means nothing
    (biff12_record(0x0A, b"x" * 300) + biff12_record(0x168, struct.pack("<H", 1) + wide_string("cmd") + wide_string(None)), "cmd"),
])
def test_xlsb_records(body, shown):
    got = found(build_ooxml({"a.bin": body}, {"a.bin": XLSB_LINK}))
    assert {t: f.detail for t, f in got.items()} == ({RUNS: shown} if shown else {})


def test_a_damaged_workbook_is_still_read():
    data = build_workbook("xlsb", [("Macro1", 2, "macrosheet")], ["Auto_Open"], LINK)
    for damage in ("no-directory", "cut"):
        if damage in DAMAGED:
            assert {SHEETS, RUNS} <= set(found(DAMAGED[damage](data)))


# ---------------------------------------------------------------- Excel 97-2003 and 5.0/95

def test_supporting_links_that_are_no_dde_link():
    own = biff_record(0x01AE, b"\1\0\1\4")                                                  # the workbook itself, and add-ins
    addin = biff_record(0x01AE, b"\1\0\1\x3a")
    book = biff_record(0x01AE, struct.pack("<HHB", 1, 13, 0) + b"\1C\x03data.xls\0\0")
    unc = biff_record(0x01AE, struct.pack("<HHB", 1, 15, 0) + b"\1\1@srv\x03dir\x03a.xls")
    objects = biff_link("Word.Document.8", r"C:\a.doc", ole=True) + biff_link("Package", r"C:\a.exe", ole=True)
    assert found(xls(biff_workbook([SHEET], more=own + addin + book + unc + objects))) == {}
    assert found(xls(biff_workbook([SHEET], more=biff_record(0x01AE, struct.pack("<HHB", 0, 7, 0) + b"cmd.exe")))) == {}
    # Items belong to the entry in front of them: after a linked object, here, the names of add-in functions.
    functions = addin + biff_record(0x0023, bytes(6) + b"\3\0ABS")
    assert found(xls(biff_workbook([SHEET], more=biff_link("cmd", "/c calc.exe", ole=True) + functions))) == {}
    both = biff_link("cmd", "/c calc.exe") + biff_record(0x0023, struct.pack("<HI", 0x7FF0, 0) + b"\2\0A1")
    assert set(found(xls(biff_workbook([SHEET], more=both)))) == {RUNS}                     # one item is enough
    places = biff_record(0x0017, struct.pack("<H", 0x30) + struct.pack("<HHH", 0x64, 0x6D63, 3) * 0x30)     # no names there
    assert found(xls(biff_workbook([SHEET], more=places))) == {}
    self5 = biff_record(0x0017, b"\x06\x03Sheet1")
    assert found(xls(biff_workbook([SHEET], version=0x500, more=self5), "Book")) == {}


def test_link_text_in_an_xls():
    assert found(xls(biff_workbook([SHEET], links=[("cmd", "/c \u0e01")])))[RUNS].detail == "cmd /c \u0e01"      # UTF-16
    nulls = biff_record(0x01AE, struct.pack("<HHB", 0, 13, 0) + b"c\0m\0d\x03/c calc")
    assert found(xls(biff_workbook([SHEET], more=nulls)))[RUNS].detail == "cmd /c calc"
    first = biff_record(0x01AE, struct.pack("<HHB", 0, 12, 0x0C) + b"\0cmd\x03/c calcX")       # bits that mean nothing here
    assert found(xls(biff_workbook([SHEET], more=first)))[RUNS].detail == "cmd /c calc"
    half = biff_record(0x01AE, struct.pack("<HHB", 0, 8, 1) + "cmd\x03/c ".encode("utf-16-le") + b"\0\xd8")   # half a character
    assert found(xls(biff_workbook([SHEET], more=half)))[RUNS].detail.startswith("cmd /c ")


@pytest.mark.parametrize("version", [0x500, 0x600])
def test_records_that_are_cut_off(version):
    link = biff_link("cmd", "/c calc.exe", version)
    for kind in (0x0085, 0x0018, 0x01AE, 0x0017, 0x0023):
        for body in (b"", b"\x20", b"\0\0", b"\0\0\x09\0", b"\0\0\x09\0\0", b"\x20" + bytes(13), b"\x20" + bytes(14)):
            record = biff_record(kind, body)
            stream = biff_workbook([("Macro1", 0, "macrosheet")], version=version, more=record + link + record)
            assert {SHEETS, RUNS} <= set(found(xls(stream))) <= {SHEETS, RUNS, OPENS}, (kind, body)


def test_links_in_the_sheets_of_an_excel_5_workbook():
    """There each sheet has its own list of links; a chart in the sheet is a part inside its part."""
    chart = biff_record(0x0809, struct.pack("<HHHH", 0x500, 0x20, 0, 0)) + biff_record(0x000A, b"")
    inside = chart + biff_link("cmd", "/c calc.exe", 0x500)
    sheets = [SHEET, ("Sheet2", 0, "worksheet")]
    assert found(xls(biff_workbook(sheets, version=0x500, inside=inside), "Book"))[RUNS].detail == "cmd /c calc.exe"
    assert found(xls(biff_workbook(sheets, inside=biff_link("cmd", "/c calc.exe")))) == {}     # from Excel 97 on there is one


def test_macro_sheet_records():
    def book(state, kind, bof):
        stream = biff_workbook([("Macro1", state, "macrosheet" if kind else "worksheet")])
        return xls(stream.replace(struct.pack("<HH", 0x600, 0x40 if kind else 0x10), struct.pack("<HH", 0x600, bof)))
    assert found(book(0x0A, 1, 0x40))[SHEETS].detail == "Macro1 (very hidden)"             # reserved bits are ignored
    assert found(build_workbook("xlsb", [("Macro1", 6, "macrosheet")]))[SHEETS].detail == "Macro1 (very hidden)"
    assert found(book(3, 1, 0x40))[SHEETS].detail == "Macro1 (hidden)"
    odd = rename(build_workbook("xlsm", [("Macro1", 1, "macrosheet")]), {'state="hidden"': 'state="\x1b[8mx"'})
    assert found(odd)[SHEETS].detail == "Macro1 (hidden)"
    assert found(book(0, 0, 0x40))[SHEETS].detail == "Macro1 (visible)"                     # its own part says macro sheet
    assert found(book(0, 0, 0x10)) == {}


@pytest.mark.parametrize("name, wide", [(b"a\0uto_open", 0), ("Auto_Open".encode("utf-16-le"), 1), ("Auto\0_Open".encode("utf-16-le"), 1)])
def test_start_names_in_disguise(name, wide):
    """Null characters in a name are skipped by Excel, and any name can be written in UTF-16."""
    body = struct.pack("<HBBHHHBBBBB", 0, 0, len(name) // (2 if wide else 1), 0, 0, 0, 0, 0, 0, 0, wide) + name
    got = found(xls(biff_workbook([("Macro1", 0, "macrosheet")], more=biff_record(0x0018, body))))
    assert set(got) == {SHEETS, OPENS}


def test_both_streams_and_embedded_workbooks():
    """A workbook saved for Excel 97 and 95 at once has two streams; one inside a Word document, its own storage."""
    old, new = biff_workbook([SHEET], links=LINK, version=0x500), biff_workbook([SHEET, ("Macro1", 1, "macrosheet")])
    got = found(build_cfb({"Workbook": new.ljust(4096, b"\0"), "Book": old.ljust(4096, b"\0")}))
    assert set(got) == {SHEETS, HIDDEN, RUNS}
    inside = {"WordDocument": bytes(4096), "ObjectPool": {"_1": {"WORKBOOK": new.ljust(4096, b"\0")}}}
    assert set(found(build_cfb(inside))) == {SHEETS, HIDDEN}
    beside = {"_1": {"WORKBOOK": {"a": b"a"}, "Workbook": new}, "_2": {"Workbook": old}}    # and a folder with the same name
    assert set(found(build_cfb(beside))) == {SHEETS, HIDDEN, RUNS}


def test_an_encrypted_workbook_is_read_once_decrypted(scanner, tmp_path):
    stream = biff_workbook([SHEET, ("Macro1", 2, "macrosheet")], ["Auto_Open"], LINK)
    for method in ("rc4", "cryptoapi"):
        data = xls(encrypt_workbook(stream, officecrypt.VELVET, method))
        assert found(data) == {}                                # what its records seem to say is noise
        rep = scan(scanner, tmp_path, "a.xls", data)
        assert {SHEETS, HIDDEN, OPENS, RUNS} <= {f.title for f in rep.findings} and rep.verdict == "malicious"


def test_workbooks_too_big_to_read_are_reported():
    """The limits are far past any real workbook, but a link could be hidden behind them."""
    def book(before, links=LINK):
        return {f.title for f in excel.biff_findings([biff_workbook([])[:20] + before + b"".join(biff_link(*link) for link in links)])}
    assert book(biff_record(0x0100, b"") * 900_000) == {RUNS} and book(biff_record(0x0100, b"") * excel.MAX_RECORDS) == {PADDED}
    assert book(biff_link("MT4", "BID") * (excel.MAX_LINKS - 1)) == {RUNS, OTHER_LINK}
    assert book(biff_link("MT4", "BID") * excel.MAX_LINKS) == {OTHER_LINK, PADDED}
    small, last = biff_workbook([SHEET]).ljust(64, b"\0"), biff_workbook([SHEET], links=LINK).ljust(64, b"\0")
    many = {f"_{i}": {f"_{j:03}": {"Workbook": small} for j in range(100)} for i in range(excel.MAX_BOOKS // 100)}
    assert set(found(build_cfb({**many, "_99": {"Workbook": last}}))) == {PADDED}
    del many["_9"]["_099"]
    assert set(found(build_cfb({**many, "_99": {"Book": last}}))) == {RUNS}


def test_the_limits_are_for_a_whole_file(monkeypatch):
    def titles(*streams):
        return set(found(build_cfb({f"_{i}": {"Workbook": s} for i, s in enumerate(streams)})))
    book, plain = biff_workbook([SHEET], links=LINK), biff_record(0x01AE, struct.pack("<HHB", 1, 13, 0) + b"\1C\x03data.xls\0\0")
    size = len(book)
    with monkeypatch.context() as m:
        m.setattr(excel, "MAX_BOOK_BYTES", 2 * size)
        assert titles(book, book) == {RUNS} and titles(book, book, book) == {RUNS, PADDED}
    with monkeypatch.context() as m:
        m.setattr(excel, "MAX_RECORDS", 11)                 # 5 in each
        assert titles(book, book) == {RUNS} and titles(book, book, book) == {RUNS, PADDED}
        parts = {f"xl/externalLinks/l{i}.bin": biff12_record(1) * 5 + xlsb_link(*LINK[0]) for i in range(3)}
        assert set(found(build_ooxml(parts))) == {RUNS, PADDED}
    monkeypatch.setattr(excel, "MAX_LINKS", 3)
    assert titles(biff_workbook([SHEET], more=3 * plain)) == set() and titles(biff_workbook([SHEET], more=4 * plain)) == {PADDED}
    for ext in ("xlsx", "xlsb"):
        assert set(found(build_workbook(ext, links=3 * LINK))) == {RUNS}
        assert set(found(build_workbook(ext, links=3 * LINK + [("MT4", "BID")]))) == {RUNS, PADDED}


def test_reading_the_parts_of_a_package(monkeypatch):
    monkeypatch.setattr(documents, "MAX_PART", 100)
    monkeypatch.setattr(documents, "MAX_PARTS", 250)
    monkeypatch.setattr(documents, "MAX_READS", 6)
    noise = bytes(i * 73 % 251 for i in range(101))
    package = documents.Package(make_zip({"a/B.xml": noise[:100], "A/b.xml": b"", "c": noise, "d": noise[:50], "e": bytes(9999)}))
    assert package.find("A/B.XML") == "a/B.xml" and package.find("b") is None               # of two, the first
    assert package.start("a/B.xml", 10) == (noise[:10], False)
    assert package.start("a/B.xml") == (noise[:100], True) == package.start("a/B.xml", 100)
    assert package.read("d") == noise[:40] and package.unread == ["d"]                      # all that is left
    assert package.read(None) == package.read("d") == b""
    package = documents.Package(package.zf)
    assert package.read("c") == noise[:100] and package.unread == []                        # big, but no padding
    assert package.read("e") == bytes(100) and package.unread == ["e"]
    assert [package.start("d", 1) for _ in range(5)] == [(noise[:1], False)] * 4 + [(b"", False)]


# ---------------------------------------------------------------- SYLK

SYLK = ('ID;PWXL;N;E\r\nP;PGeneral\r\nO;L;E;D;V0;K47;G100 0.001\r\nNN;NAuto_Open;ER1C1\r\nC;Y1;X1;K0;EEXEC("calc.exe")\r\n'
        "C;Y2;K0;EHALT()\r\nE\r\n")


@pytest.mark.parametrize("name, data, titles", [
    ("a.slk", SYLK, {SHEETS, OPENS, CALLS}), ("a.csv", SYLK, {SHEETS, OPENS, CALLS}),
    ("a.slk", SYLK.replace("\r\n", "\n"), {SHEETS, OPENS, CALLS}),
    ("a.slk", SYLK.replace("Auto_Open", "Auto_openen"), {SHEETS, OPENS, CALLS}),            # as Dutch Excel names it
    ("a.slk", SYLK.replace("Auto_Open", "Auto_ouvrir"), {SHEETS, OPENS, CALLS}),            # and French
    ("a.slk", SYLK.replace("Auto_Open", "Auto_Close"), {SHEETS, CLOSES, CALLS}), ("a.slk", SYLK.replace("Auto_Open", "Rates"), {SHEETS, CALLS}),
    ("a.slk", SYLK.replace("EXEC", "EX\x1b$5C"), {SHEETS, OPENS, CALLS}), ("a.slk", SYLK.replace("EXEC(", 'EXEC\x1b"8'), {SHEETS, OPENS, CALLS}),
    ("a.slk", SYLK.replace("NAuto_Open", "NA\x1b'5to_Open"), {SHEETS, OPENS, CALLS}),
    ("a.slk", SYLK.replace("NAuto_Open", "N\0Auto\0_Open"), {SHEETS, OPENS, CALLS}),
    ("a.slk", SYLK.replace("EXEC", "SUM"), {SHEETS, OPENS}), ("a.slk", SYLK.replace("NN;", "XX;").replace("EXEC", "SUM"), {SHEETS}),
    ("a.slk", SYLK.replace("O;L;E;", "O;L;"), set()),                                       # a sheet, not a macro sheet
    ("a.slk", SYLK.replace("O;L;E;", "O;L;;E;"), set()), ("a.txt", "x" + SYLK, set()),
])
def test_sylk_macros(scanner, tmp_path, name, data, titles):
    rep = scan(scanner, tmp_path, name, data.encode())
    assert {f.title for f in rep.findings if f.group == documents.MACRO} == titles


# ---------------------------------------------------------------- files built to be slow

BIG = 8 << 20


@pytest.mark.parametrize("kind", ["biff-empty", "biff-names", "biff-links", "biff-sheets", "biff12-empty", "biff12-names", "biff12-size", "xlsx-names",
                                  "sylk-o", "sylk-nn", "sylk-e"])
def test_slow_files_are_quick(kind):
    head = biff_workbook([SHEET])[:20]
    if kind.startswith("biff-"):
        record = {"empty": biff_record(0x0100, b""), "names": biff_record(0x0018, bytes(3) + b"\1" + bytes(12)),
                  "links": biff_link("a", "b"), "sheets": biff_record(0x0085, bytes(5) + b"\1\1\0M")}[kind[5:]]
        def run():
            excel.biff_findings([head + record * (BIG // len(record))])
    elif kind.startswith("biff12"):
        record = {"empty": biff12_record(1), "names": biff12_record(0x27, bytes(9) + wide_string("a")), "size": b"\xff"}[kind[7:]]
        data = build_ooxml({"xl/workbook.bin": record * (BIG // len(record)), "xl/macrosheets/a.bin": b""})
        def run():
            documents.ooxml_findings(data)
    elif kind == "xlsx-names":
        data = build_ooxml({"xl/workbook.xml": b"<w>" + b"<sheet a='b'/><definedName name='a'>" * (BIG // 36), "xl/macrosheets/a.xml": b"<f>" * 9999})
        def run():
            documents.ooxml_findings(data)
    else:
        line = {"sylk-o": b"O;" + b";E" * 500 + b"\n", "sylk-nn": b"NN;Nauto\n", "sylk-e": b"C;EEXEC(1)\n"}[kind]
        data = b"ID;P\nO;E\n" + line * (BIG // len(line))
        def run():
            excel.sylk_findings(data)
    start = time.perf_counter()
    run()
    assert time.perf_counter() - start < 8
