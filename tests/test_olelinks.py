"""Linked OLE objects: documents whose objects point at a file or web address (CVE-2017-0199 and
its relatives)."""
import struct

import pytest

from zscan import oleobjects, olelinks
from zscan.archives import Budget, Limits
from zscan.olelinks import Link
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

import object_samples
from samples import (NEW_MONIKER, SCRIPT_MONIKER, SOAP_MONIKER, Storage, build_cfb, build_ooxml, build_ppt,
                     composite_moniker, file_moniker, item_moniker, link_object, moniker, ole1_link,
                     ole1_object, ole_link_stream, rels, rtf_object, url_moniker)

URL = "http://203.0.113.7/invoice.hta"
SCRIPTLET = "C:\\Users\\me\\AppData\\Local\\Temp\\task.sct"
REMOTE = "Document fetches a remote object when opened"
EXPLOIT_STYLE = "Document opens an exploit-style link when loaded"
RUNS = "Document object is linked to a file that runs code"
LINKED = "Document object is linked to a file"
ANTI = moniker("00000305-0000-0000-C000-000000000046", struct.pack("<I", 1))


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def scan(scanner, tmp_path, data, name):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def doc(*objects) -> bytes:
    """A Word 97-2003 file with objects under ObjectPool."""
    tree = {"WordDocument": b"\xec\xa5" + bytes(510), "1Table": bytes(512)}
    tree["ObjectPool"] = {f"_{1572084892 + i}": o for i, o in enumerate(objects)}
    return build_cfb(tree)


def object_file(storage: Storage) -> bytes:
    return build_cfb(dict(storage), root_clsid=storage.clsid)


def found(data, kind="ole") -> dict:
    """{title: finding} for the objects of a document."""
    objects = oleobjects.Objects(data, kind)
    list(objects.members(Budget(Limits())))
    return {f.title: f for f in objects.found}


def links(stream: bytes) -> list:
    return [[(link.kind, link.target) for link in chain] for chain in olelinks.ole_links(stream)]


def soap(text: str) -> bytes:
    raw = text.encode("utf-16-le") + b"\0\0"
    return moniker(SOAP_MONIKER, struct.pack("<I", len(raw)) + raw)


def claiming(m: bytes, size: int) -> bytes:
    """An \\x01Ole stream whose absolute source says it holds size bytes of the moniker m, though
    all of m follows."""
    stream = bytearray(ole_link_stream(m))
    struct.pack_into("<I", stream, 24, 4 + size)
    return bytes(stream)


# ---------------------------------------------------------------- reading the \x01Ole stream

def test_the_specification_example():
    """Microsoft's own example: an object linked to an Excel workbook by file monikers, the absolute
    one followed by a Windows link-tracking block."""
    assert links(object_samples.OLE_LINK_EXAMPLE) == [[("file", "..\\test.xls")],
                                                      [("file", "E:\\oleds\\excel\\test.xls")]]
    assert olelinks.rate("ObjectPool/_1", olelinks.ole_links(object_samples.OLE_LINK_EXAMPLE)) == [
        (1, LINKED, "ObjectPool/_1: E:\\oleds\\excel\\test.xls")]


def test_an_embedded_object_has_no_link():
    assert olelinks.ole_links(struct.pack("<5I", 0x02000001, 0, 0, 0, 0)) == []


@pytest.mark.parametrize("serial", [True, False])
def test_url_moniker(serial):
    assert links(ole_link_stream(url_moniker(URL, serial=serial))) == [[("url", URL)]]


def test_file_moniker_in_the_ansi_code_page_only():
    assert links(ole_link_stream(file_moniker("C:\\Daten\\Übersicht.xls", wide=False))) == [
        [("file", "C:\\Daten\\Übersicht.xls")]]


def test_file_moniker_prefers_its_unicode_path():
    stream = ole_link_stream(file_moniker("C:\\Reports\\売上.xlsx", extra=b"\x10\x00\x00\x00\x05\x00" + bytes(16)))
    assert links(stream) == [[("file", "C:\\Reports\\売上.xlsx")]]


def test_a_unicode_path_is_read_only_within_its_block():
    m = bytearray(file_moniker(SCRIPTLET))
    struct.pack_into("<I", m, 16 + 6 + len(SCRIPTLET) + 1 + 24 + 4, 1000)     # the path's length in bytes
    assert links(ole_link_stream(composite_moniker(bytes(m), item_moniker("Sheet1")))) == [
        [("file", SCRIPTLET), ("item", "Sheet1")]]


def test_a_path_far_up_is_shown_shortened():
    assert links(ole_link_stream(file_moniker("x.xls", anti=5000))) == [[("file", "..\\" * 64 + "x.xls")]]


def test_relative_and_absolute_sources():
    stream = ole_link_stream(file_moniker("C:\\Data\\Book1.xlsx"), relative=file_moniker("Book1.xlsx", anti=1))
    assert links(stream) == [[("file", "..\\Book1.xlsx")], [("file", "C:\\Data\\Book1.xlsx")]]


def test_the_reserved_moniker_is_skipped():
    """Office ignores the reserved moniker stream, so a link put there goes nowhere."""
    stream = ole_link_stream(file_moniker("C:\\Data\\Book1.xlsx"), reserved=url_moniker(URL))
    assert links(stream) == [[("file", "C:\\Data\\Book1.xlsx")]]


def test_composite_moniker_with_an_item():
    """How Excel links a range: the workbook, then the cells."""
    stream = ole_link_stream(composite_moniker(file_moniker("C:\\Data\\Book1.xlsx"), item_moniker("Sheet1!R1C1:R4C2")))
    assert links(stream) == [[("file", "C:\\Data\\Book1.xlsx"), ("item", "Sheet1!R1C1:R4C2")]]


def test_each_moniker_of_a_composite_is_read_in_turn():
    m = composite_moniker(url_moniker(URL), file_moniker(SCRIPTLET, extra=bytes(40)), item_moniker("Sheet1"), ANTI)
    assert links(ole_link_stream(m)) == [[("url", URL), ("file", SCRIPTLET), ("item", "Sheet1"), ("anti", "")]]


def test_a_moniker_of_unknown_layout_ends_the_reading():
    stream = ole_link_stream(composite_moniker(moniker(NEW_MONIKER, bytes(16)), file_moniker("C:\\x.sct")))
    assert [[kind for kind, _ in chain] for chain in links(stream)] == [["new"]]


def test_nested_composites_are_read_through():
    m = url_moniker(URL)
    for _ in range(20):
        m = composite_moniker(m)
    assert links(ole_link_stream(m)) == [[("url", URL)]]


def test_links_of_too_many_monikers():
    """No real link has more than a few monikers. A longer one is reported rather than cut short in
    silence, since padding (flat or nested) could otherwise hide where it leads."""
    flat = links(ole_link_stream(composite_moniker(*[ANTI] * 100, url_moniker(URL))))
    assert len(flat[0]) == olelinks.MAX_MONIKERS and flat[0][-1] == ("too-many", "")
    nested = url_moniker(URL)
    for _ in range(100):
        nested = composite_moniker(nested)
    assert links(ole_link_stream(nested)) == [[("too-many", "")]]
    f = found(doc(link_object(nested)))[olelinks.TOO_COMPLEX]
    assert f.severity == 3 and f.detail == ("ObjectPool/_1572084892: a link of more than 64 parts, which is never "
                                            "needed and can hide where the link leads")


@pytest.mark.parametrize("m, short, expected", [
    (url_moniker(URL), 1, []),
    (file_moniker(SCRIPTLET, wide=False), 1, []),
    (file_moniker(SCRIPTLET), 1, []),
    (composite_moniker(file_moniker(SCRIPTLET), item_moniker("Sheet1")), 1, [[("file", SCRIPTLET)]]),
    (composite_moniker(url_moniker(URL), ANTI), len(ANTI), [[("url", URL)]]),
])
def test_a_moniker_is_read_only_within_its_stream(m, short, expected):
    assert links(claiming(m, len(m) - short)) == expected


def test_a_stream_that_ends_inside_a_moniker():
    assert olelinks.ole_links(ole_link_stream(moniker(olelinks.URL_MONIKER))[:44]) == []   # a class ID only
    assert olelinks.carve(b"junk" + moniker(olelinks.URL_MONIKER)) == []


@pytest.mark.parametrize("cut", [21, 24, 30, 40, 60, 90, 120])
def test_cut_streams(cut):
    stream = ole_link_stream(composite_moniker(file_moniker(SCRIPTLET), url_moniker(URL)))
    got = olelinks.ole_links(stream[:cut])
    assert all(isinstance(link, Link) for chain in got for link in chain)


def test_sizes_that_run_past_the_stream():
    stream = bytearray(ole_link_stream(url_moniker(URL)))
    struct.pack_into("<I", stream, 24, 5000)                # the absolute moniker's size
    assert olelinks.ole_links(bytes(stream)) == []
    struct.pack_into("<I", stream, 24, 8)                   # too small for a class ID
    assert olelinks.ole_links(bytes(stream)) == []


def test_text_of_a_moniker_of_unknown_layout():
    """What is shown of one: its first run of 4 or more readable characters."""
    data = b"\x07ab\x00wsdl=http://203.0.113.7/x\x00"
    f = found(doc(link_object(moniker(SOAP_MONIKER, data))))["OLE link exploit (CVE-2017-8759)"]
    assert "a SOAP moniker (wsdl=http://203.0.113.7/x)" in f.detail


@pytest.mark.parametrize("m, kind", [
    (url_moniker(URL), "url"), (file_moniker(SCRIPTLET), "file"), (composite_moniker(item_moniker("x")), "item"),
    (soap("soap:wsdl=http://203.0.113.7/x"), "soap"), (moniker(NEW_MONIKER, bytes(16)), "new"),
    (moniker(SCRIPT_MONIKER, bytes(8)), "script")])
def test_carving_finds_each_kind_of_link(m, kind):
    assert [chain[0].kind for chain in olelinks.carve(b"junk" + m)] == [kind]


def test_carving_stops_at_32_links():
    assert len(olelinks.carve(url_moniker(URL) * 40)) == 32


def test_control_characters_are_dropped():
    assert links(ole_link_stream(url_moniker("http://203.0.113.7/\x1b[2Jx\r\n.hta"))) == [
        [("url", "http://203.0.113.7/[2Jx.hta")]]


# ---------------------------------------------------------------- what a link means

def test_link_to_a_web_address(scanner, tmp_path):
    """CVE-2017-0199 in a Word 97-2003 file."""
    data = doc(link_object(url_moniker(URL)))
    f = found(data)[REMOTE]
    assert f.severity == 4 and f.group == olelinks.LINKED
    assert f.detail.startswith(f"ObjectPool/_1572084892: {URL}: an OLE link") and "CVE-2017-0199" in f.detail
    rep = scan(scanner, tmp_path, data, "invoice.doc")
    assert rep.verdict == "suspicious" and REMOTE in {x.title for x in rep.findings}


@pytest.mark.parametrize("url", ["mhtml:http://203.0.113.7/x.html!x-usc:http://203.0.113.7/x.html",
                                 "ms-msdt:/id PCWDiagnostic /skip force", "script:http://203.0.113.7/x.sct",
                                 "javascript:eval('1')"])
def test_link_to_a_handler_that_runs_code(url):
    f = found(doc(link_object(url_moniker(url))))[EXPLOIT_STYLE]
    assert f.severity == 5 and url[:20] in f.detail


@pytest.mark.parametrize("path", ["\\\\203.0.113.7\\share\\chart.xlsx", "//203.0.113.7/share/chart.xlsx",
                                  "\\\\?\\UNC\\203.0.113.7\\share\\chart.xlsx",
                                  "\\\\files.example.com@SSL\\DavWWWRoot\\chart.xlsx"])
def test_link_to_another_computer(path):
    f = found(doc(link_object(file_moniker(path))))[REMOTE]
    assert f.severity == 4 and "sign-in hash" in f.detail


@pytest.mark.parametrize("url, title", [
    ("file://203.0.113.7/share/x.doc", REMOTE),
    ("file:///C:/Reports/q3.xlsx", LINKED),
    ("file://localhost/C:/Reports/q3.xlsx", LINKED),
    ("FILE:C:/Reports/run.bat", RUNS),
])
def test_file_urls(url, title):
    assert title in found(doc(link_object(url_moniker(url))))


def test_a_file_moniker_holding_an_address():
    assert REMOTE in found(doc(link_object(file_moniker("http://203.0.113.7/x.doc"))))


def test_a_url_moniker_holding_a_path():
    assert RUNS in found(doc(link_object(url_moniker("C:\\Users\\Public\\update.exe"))))


@pytest.mark.parametrize("path, what", [(SCRIPTLET, "runs code when opened"),
                                        ("C:\\Users\\Public\\update.exe", "is a program or installer"),
                                        ("\\\\?\\C:\\Tools\\setup.msi", "is a program or installer")])
def test_link_to_a_local_file_that_runs_code(path, what):
    f = found(doc(link_object(file_moniker(path))))[RUNS]
    assert f.severity == 4 and f.detail == f"ObjectPool/_1572084892: {path}, which {what}"


def test_link_to_a_local_document_is_noted_only(scanner, tmp_path):
    data = doc(link_object(composite_moniker(file_moniker("C:\\Data\\Book1.xlsx"), item_moniker("Sheet1!R1C1:R4C2"))))
    assert found(data)[LINKED].severity == 1
    assert scan(scanner, tmp_path, data, "report.doc").verdict == "clean"


@pytest.mark.parametrize("m", [url_moniker(""), file_moniker("")])
def test_a_link_to_nothing(m):
    assert found(doc(link_object(m))) == {}


def test_link_to_an_address_of_another_kind():
    f = found(doc(link_object(url_moniker("notes://server/db.nsf"))))["Document object is linked to an address"]
    assert f.severity == 1


def test_soap_moniker():
    f = found(doc(link_object(soap("soap:wsdl=http://203.0.113.7/x.txt"))))["OLE link exploit (CVE-2017-8759)"]
    assert f.severity == 5 and "soap:wsdl=http://203.0.113.7/x.txt" in f.detail


def test_composite_with_a_new_moniker(scanner, tmp_path):
    """CVE-2017-8570: a file moniker to a scriptlet, then a new moniker."""
    data = doc(link_object(composite_moniker(file_moniker(SCRIPTLET), moniker(NEW_MONIKER, bytes(16)))))
    got = found(data)
    assert got["OLE link exploit (CVE-2017-8570)"].detail == (
        f"ObjectPool/_1572084892: a link to {SCRIPTLET} with a new moniker, which runs it as a scriptlet")
    assert got[RUNS].severity == 4
    assert scan(scanner, tmp_path, data, "order.doc").verdict == "malicious"


def test_a_web_address_with_a_new_moniker():
    m = composite_moniker(url_moniker("http://203.0.113.7/x.sct"), moniker(NEW_MONIKER, bytes(16)))
    f = found(doc(link_object(m)))["OLE link exploit (CVE-2017-8570)"]
    assert f.detail == ("ObjectPool/_1572084892: a link to http://203.0.113.7/x.sct with a new moniker, which runs "
                        "it as a scriptlet")


def test_script_moniker():
    f = found(doc(link_object(moniker(SCRIPT_MONIKER, bytes(8)))))["OLE link exploit (CVE-2017-0199)"]
    assert f.detail == "ObjectPool/_1572084892: a script moniker, which runs a scriptlet"


def test_monikers_of_other_kinds():
    got = found(doc(link_object(moniker("0000031A-0000-0000-C000-000000000046", bytes(16))),
                    link_object(moniker("12345678-1234-1234-1234-123456789ABC", bytes(16)))))
    f = got["Document object is linked in an unusual way"]
    assert f.severity == 2 and f.detail.startswith("ObjectPool/_1572084893:") and "12345678-1234" in f.detail
    assert len(got) == 1
    assert found(doc(link_object(moniker("0000031A-0000-0000-C000-000000000046", bytes(16))))) == {}   # only a part


def test_both_sources_are_rated():
    """Office uses the relative source when there is one: a remote one there can't hide behind a
    harmless absolute one."""
    got = found(doc(link_object(file_moniker("C:\\Data\\Book1.xlsx"), relative=url_moniker(URL))))
    assert set(got) == {REMOTE, LINKED}


def test_several_links_count_once(scanner, tmp_path):
    data = doc(*[link_object(url_moniker(f"http://203.0.113.{i}/x.doc")) for i in range(3)])
    rep = scan(scanner, tmp_path, data, "many.doc")
    assert [f.title for f in rep.findings].count(REMOTE) == 3 and rep.score == 35


def test_too_many_linked_objects(monkeypatch):
    monkeypatch.setattr(oleobjects, "MAX_OBJECTS", 2)
    objects = oleobjects.Objects(doc(*[link_object(url_moniker(URL)) for _ in range(4)]), "ole")
    list(objects.members(Budget(Limits())))
    assert len(objects.links) == 2


def test_excel_object_storage():
    data = build_cfb({"Workbook": bytes(512), "MBD0A1B2C3D": dict(link_object(url_moniker(URL)))})
    assert found(data)[REMOTE].detail.startswith("MBD0A1B2C3D: ")


# ---------------------------------------------------------------- where links are carried

def test_rtf_ole2link_object(scanner, tmp_path):
    """The usual CVE-2017-0199 document: an RTF object of class OLE2Link whose OLE file links to a
    web address. The document names it, and so does the object."""
    rtf = rtf_object(ole1_object("OLE2Link", object_file(link_object(url_moniker(URL)))), objclass="Word.Document.8")
    assert found(rtf, "rtf")[REMOTE].detail.startswith(f"Object 1: {URL}")
    rep = scan(scanner, tmp_path, rtf, "invoice.rtf")
    assert REMOTE in {f.title for f in rep.findings}
    child = [n for n in rep.iter_tree() if n.path.endswith("!Object 1")]
    assert [f.detail for f in child[0].findings if f.title == REMOTE][0].startswith(f"{URL}: an OLE link")


def test_rtf_ole2link_object_without_unpacking(tmp_path):
    rtf = rtf_object(ole1_object("OLE2Link", object_file(link_object(url_moniker(URL)))))
    rep = scan(Scanner(YaraEngine(community=False), unpack=False, own_hashes=frozenset()), tmp_path, rtf, "x.rtf")
    assert REMOTE in {f.title for f in rep.findings}


def test_rtf_ole2link_object_whose_ole_file_is_damaged():
    cfb = bytearray(object_file(link_object(url_moniker(URL))))
    cfb[0x30:0x34] = b"\xff\xff\xff\x7f"                    # the first directory sector: nowhere
    rtf = rtf_object(ole1_object("OLE2Link", bytes(cfb)))
    assert REMOTE in found(rtf, "rtf")
    assert REMOTE in found(rtf_object(ole1_object("OLE2Link", b"junk" + url_moniker(URL))), "rtf")


@pytest.mark.parametrize("topic, title", [("\\\\203.0.113.7\\share\\book.xls", REMOTE),
                                          ("http://203.0.113.7/book.xls", REMOTE),
                                          ("C:\\Data\\book.xls", LINKED)])
def test_rtf_ole1_link(topic, title):
    f = found(rtf_object(ole1_link("Excel.Sheet.8", topic, "Sheet1!R1C1")), "rtf")[title]
    assert f.detail.startswith(f"Object 1 (Excel.Sheet.8): {topic}")


def test_rtf_ole1_objects_of_other_formats_are_not_links():
    """Format 1 is a link, 2 an embedded object; a presentation-only object (5) has no source."""
    def name(text):
        return struct.pack("<I", len(text) + 1) + text.encode() + b"\0"
    static = struct.pack("<II", 0x0501, 5) + name("METAFILEPICT") + name(SCRIPTLET) + bytes(16)
    assert found(rtf_object(static), "rtf") == {}


def test_rtf_ole1_link_cut_short():
    raw = ole1_link("Excel.Sheet.8", "\\\\203.0.113.7\\share\\book.xls")
    assert olelinks.ole1_link(raw) == ("Excel.Sheet.8", "\\\\203.0.113.7\\share\\book.xls")
    assert olelinks.ole1_link(raw[:40]) is None                 # inside the topic


def test_rtf_ole1_link_without_a_topic():
    assert found(rtf_object(ole1_link("Excel.Sheet.8", "")), "rtf") == {}


def test_powerpoint_object():
    ppt = build_ppt([object_file(link_object(url_moniker(URL)))])
    assert found(ppt)[REMOTE].detail.startswith(f"Object 1: {URL}")


def test_office_2007_object_file(scanner, tmp_path):
    docx = build_ooxml({"word/embeddings/oleObject1.bin": object_file(link_object(url_moniker(URL))),
                        "word/_rels/document.xml.rels": rels()})
    rep = scan(scanner, tmp_path, docx, "x.docx")
    child = [n for n in rep.iter_tree() if n.path.endswith("oleObject1.bin")]
    assert child and REMOTE in {f.title for f in child[0].findings}
    assert rep.verdict == "suspicious"


@pytest.mark.parametrize("name", ["package.doc", "package.xls", "package.ppt", "formula.xls"])
def test_libreoffice_objects_are_embedded_not_linked(name):
    """LibreOffice writes the 20-byte \\x01Ole stream of an embedded object: no link."""
    import olefile
    data = object_samples.FILES[name]
    ole = olefile.OleFileIO(data)
    streams = [p for p in ole.listdir() if p[-1] == "\x01Ole"]
    assert streams and all(ole.get_size(p) == 20 for p in streams)
    objects = oleobjects.Objects(data, "ole")
    list(objects.members(Budget(Limits())))
    assert objects.links == []
