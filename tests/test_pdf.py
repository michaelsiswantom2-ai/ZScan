"""PDF files: the scripts they run, the programs they start, the files they carry and what hides in
or after them. Every document is built here (see the PDF builders in samples.py); the only
"malware" is EICAR."""
import base64
import hashlib
import random
import re
import unicodedata
import zipfile
import zlib

import pytest

from zscan import ciphers, pdf, pdfcrypt
from zscan.archives import Budget, Limits, iter_members
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import (EICAR, PDF_ENCRYPTIONS, benign_pe, build_elf, build_pdf, encrypt_pdf, lzw_encode, make_zip,
                     object_stream, pdf_attachment, pdf_document, pdf_objects, pdf_stream, rle_encode)


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def write(tmp_path, data, name="document.pdf"):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def scan(scanner, tmp_path, data, name="document.pdf"):
    return scanner.scan_file(write(tmp_path, data, name))


def titles(rep):
    return {f.title: f for f in rep.findings}


def children(rep):
    return {c.path.split("!", 1)[1]: c for c in rep.iter_tree() if c is not rep}


def opened(data, limits=None):
    """(the Pdf object, [(member name, data or note)])."""
    doc = pdf.Pdf(data)
    parts = [(m.name, m.data if m.data is not None else m.note) for m in doc.members(Budget(limits or Limits()))]
    return doc, parts


def found(data):
    """{title: finding}: the document's own warning signs, without scanning what it carries."""
    doc, _ = opened(data)
    return {f.title: f for f in doc.findings("x.pdf", [])}


def script(data) -> bytes:
    return dict(opened(data)[1]).get("javascript.js", b"")


def js_action(code: bytes) -> bytes:
    return b"<< /Type /Action /S /JavaScript /JS (" + code + b") >>"


def launch(win: bytes = b"", f: bytes = b"") -> bytes:
    return (b"<< /Type /Action /S /Launch " + (b"/Win << " + win + b" >> " if win else b"")
            + (b"/F " + f if f else b"") + b" >>")


def link(action: bytes) -> bytes:
    return b"<< /Type /Annot /Subtype /Link /Rect [72 72 144 90] /A " + action + b" >>"


def parse(text: bytes):
    return pdf._Parser(text, {}).parse(0)[0]


OPENING = b"/OpenAction 5 0 R"


# ---------------------------------------------------------------- an ordinary document

def test_ordinary_document_is_clean(scanner, tmp_path):
    rep = scan(scanner, tmp_path, pdf_document())
    assert rep.file_type == "pdf" and rep.verdict == "clean"
    assert rep.findings == [] and rep.children == [] and rep.unscanned == []


def test_page_text_is_not_read_as_commands(scanner, tmp_path):
    page = pdf_stream(b"BT /F1 12 Tf 72 700 Td (Run powershell -nop -enc SQBFAFgA then cmd.exe /c del) Tj ET")
    rep = scan(scanner, tmp_path, pdf_document(objects={4: page}))
    assert b"powershell -nop -enc " in write(tmp_path, pdf_document(objects={4: page})).read_bytes()
    assert rep.verdict == "clean" and rep.findings == []


# ---------------------------------------------------------------- reading objects

def test_values():
    v = parse(b"<< /Type /Catalog /Count 3 /Ratio -1.5 /Small .5 /Yes true /No false /Nothing null "
              b"/Kids [1 0 R 2 0 R] /Str (a\\(b\\)c) /Hex <48 65 6C6C6F 7> /Huge 123456789012345678901234 >>")
    assert v == {"Type": "Catalog", "Count": 3, "Ratio": -1.5, "Small": 0.5, "Yes": True, "No": False,
                 "Nothing": None, "Kids": [pdf.Ref(1, 0), pdf.Ref(2, 0)], "Str": b"a(b)c", "Hex": b"Hellop",
                 "Huge": 0}
    assert isinstance(v["Type"], pdf.Name)
    assert pdf._Parser(b"5 0 R", {}).parse(0) == (pdf.Ref(5, 0), 5)
    assert parse(b"5 0 obj") == 5


def test_strings():
    assert parse(b"(a (nested) string)") == b"a (nested) string"
    assert parse(b"(\\101\\102\\0533 tab\\tq\\q)") == b"AB+3 tab\tqq"
    assert parse(b"(one \\\ntwo \\\r\nthree)") == b"one two three"
    assert parse(b"(cut short") == b"cut short"
    assert pdf._text(b"\xfe\xff\x00h\x00i") == "hi"
    assert pdf._text(b"\xff\xfeh\x00i\x00") == "hi"
    assert pdf._text(b"\xef\xbb\xbfcaf\xc3\xa9") == "café"
    assert pdf._text(b"caf\xe9") == "café"


def test_disguised_names_are_decoded_and_noted():
    disguised = {}
    v, _ = pdf._Parser(b"<< /S /J#61vaScript /J#53 (app.alert(1)) /Helvetica#20Bold 1 >>", disguised).parse(0)
    assert v == {"S": "JavaScript", "JS": b"app.alert(1)", "Helvetica Bold": 1}
    assert disguised == {"/J#61vaScript": "JavaScript", "/J#53": "JS"}


def test_damaged_values_are_read_forgivingly():
    p = pdf._Parser(b"<< /A 1 junk /B [1 2 >> 7 endobj", {})
    assert p.parse(0)[0] == {"A": 1, "B": [1, 2]} and p.stop == b"endobj"
    assert parse(b"]] >> << /A 1 >>") == {"A": 1}
    assert parse(b"<< /A [1 2") == {"A": [1, 2]}
    with pytest.raises(pdf._Malformed):
        parse(b"[" * 200)


def test_absurd_nesting_skips_only_that_object():
    data = pdf_document(objects=[b"[" * 1000 + b"]" * 1000, js_action(b"app.alert(1);")])
    assert found(data)["PDF contains JavaScript"].severity == 1


# ---------------------------------------------------------------- stream filters

TEXT = b"app.alert('hello');\n" * 40 + bytes(range(256)) * 3


@pytest.mark.parametrize("filters", [(), ("FlateDecode",), ("ASCIIHexDecode",), ("ASCII85Decode",), ("LZWDecode",),
                                     ("RunLengthDecode",), ("ASCII85Decode", "FlateDecode"), ("AHx", "LZW"),
                                     ("Fl",), ("A85", "RL")])
def test_filters(filters):
    doc, _ = opened(pdf_document(objects=[pdf_stream(TEXT, filters=filters)]))
    assert doc.decode(doc.objects[5], 1 << 20) == (TEXT, "")


def test_lzw():
    vector = bytes.fromhex("800B6050220C0C8501")          # the example in the PDF specification
    assert pdf._unlzw(vector, 100) == b"-----A---B" and lzw_encode(b"-----A---B") == vector
    data = random.Random(1).randbytes(3000) * 30          # long enough for 12-bit codes and cleared tables
    for early in (0, 1):
        assert pdf._unlzw(lzw_encode(data, early), 1 << 20, early) == data
    stream = pdf_stream(lzw_encode(data, 0), b"/Filter /LZWDecode /DecodeParms << /EarlyChange 0 >>")
    doc, _ = opened(pdf_document(objects=[stream]))
    assert doc.decode(doc.objects[5], 1 << 20) == (data, "")
    assert pdf._unlzw(vector[:4] + b"\xff\xff", 100) == b"---"      # damaged: what came before


def test_damaged_and_headerless_flate():
    data = bytes(random.Random(2).choice(b"abc ") for _ in range(50_000))
    packed = zlib.compress(data)
    cut = pdf._inflate(packed[:len(packed) // 2], 1 << 20)
    assert 0 < len(cut) < len(data) and data.startswith(cut)
    assert pdf._inflate(packed[:-4] + b"\0\0\0\0", 1 << 20) == data          # a bad checksum
    raw = zlib.compressobj(9, zlib.DEFLATED, -15)
    assert pdf._inflate(raw.compress(data) + raw.flush(), 1 << 20) == data   # no zlib header at all
    assert len(pdf._inflate(packed, 100)) == 101                            # stops past the limit


def test_ascii_filters():
    assert pdf._un85(b"<~z~>", 100) == b"\0\0\0\0"
    assert pdf._un85(base64.a85encode(b"hello world") + b"~>", 100) == b"hello world"
    assert pdf._un85(base64.a85encode(b"hello world!")[:10] + b"{{{{{", 100) == b"hello wo"
    assert pdf._unhex(b"48 65\n6c6C6f>junk", 100) == b"Hello"
    assert pdf._unhex(b"7>", 100) == b"\x70"
    assert pdf._unrle(rle_encode(b"aaaaaaaaab" * 50), 1 << 20) == b"aaaaaaaaab" * 50


def png_rows(data: bytes, row: int, bpp: int) -> bytes:
    """data with PNG predictors applied, one filter type after another (0-4) row by row."""
    out, prev = bytearray(), bytes(row)
    for r, start in enumerate(range(0, len(data), row)):
        line, kind = data[start:start + row], r % 5
        out.append(kind)
        for i, x in enumerate(line):
            a = line[i - bpp] if i >= bpp else 0
            b, c = prev[i], prev[i - bpp] if i >= bpp else 0
            p = a + b - c
            paeth = a if abs(p - a) <= abs(p - b) and abs(p - a) <= abs(p - c) else b if abs(p - b) <= abs(p - c) else c
            out.append((x - (0, a, b, (a + b) // 2, paeth)[kind]) & 0xFF)
        prev = line
    return bytes(out)


def test_predictors():
    data = random.Random(3).randbytes(6 * 40)
    assert pdf._predict(png_rows(data, 6, 3), {"Predictor": 12, "Colors": 3, "Columns": 2}) == data
    tiff = bytearray(data)
    for start in range(0, len(tiff), 12):
        for i in range(start + 11, start + 2, -1):
            tiff[i] = (data[i] - data[i - 3]) & 0xFF
    assert pdf._predict(bytes(tiff), {"Predictor": 2, "Colors": 3, "Columns": 4}) == data
    stream = pdf_stream(zlib.compress(png_rows(data, 6, 1)), b"/Filter /FlateDecode /DecodeParms << /Predictor 15 "
                        b"/Columns 6 >>")
    doc, _ = opened(pdf_document(objects=[stream]))
    assert doc.decode(doc.objects[5], 1 << 20) == (data, "")
    assert pdf._predict(b"\x02abc", {"Predictor": 12, "Columns": 1 << 20, "Colors": 32}) == b"\x02abc"


def test_what_cannot_be_undone_is_said():
    doc, _ = opened(pdf_document(objects=[pdf_stream(b"\xff\xd8\xff\xe0", b"/Filter /DCTDecode"),
                                          pdf_stream(b"41>", b"/Filter [/AHx /JBIG2Decode]"),
                                          pdf_stream(b"41>", b"/Filter [" + b"/AHx " * 9 + b"]"),
                                          pdf_stream(b"x" * 1000)]))
    assert doc.decode(doc.objects[5], 100) == (b"\xff\xd8\xff\xe0", "/DCTDecode")
    assert doc.decode(doc.objects[6], 100) == (b"A", "/JBIG2Decode")
    assert doc.decode(doc.objects[7], 100) == (b"", "9 filters")
    assert doc.decode(doc.objects[8], 10) == (b"x" * 10, pdf.TOO_LARGE)


# ---------------------------------------------------------------- the file's structure

def test_objects_in_an_object_stream():
    packed = object_stream({6: js_action(b"app.alert('packed');"), 7: b"<< /Type /Annot /Subtype /Link >>"})
    doc, parts = opened(pdf_document(catalog=b"/OpenAction 6 0 R", objects={5: packed}))
    assert "PDF runs JavaScript automatically" in {f.title for f in doc.findings("x.pdf", [])}
    assert b"app.alert('packed');" in dict(parts)["javascript.js"]
    assert isinstance(doc.objects[7], pdf._Packed)          # read only once something points at it
    assert doc.resolve(pdf.Ref(7, 0)) == {"Type": "Annot", "Subtype": "Link"}


@pytest.mark.parametrize("length", [b"5", b"999999", b"-3", b"(x)", b"9 0 R"])
def test_a_wrong_length_does_not_matter(length):
    code = b"app.alert('length');"
    data = pdf_document(catalog=OPENING, objects={5: b"<< /S /JavaScript /JS 6 0 R >>",
                                                  6: pdf_stream(code, length=length)})
    assert script(data).endswith(b"\n" + code + b"\n")


def test_length_in_a_later_object():
    code = b"var a = 1;\nendstream\nendobj\nvar b = 2;"
    data = pdf_document(catalog=OPENING, objects={5: b"<< /S /JavaScript /JS 6 0 R >>",
                                                  6: pdf_stream(code, length=b"7 0 R"), 7: b"%d" % len(code)})
    assert script(data).endswith(b"\n" + code + b"\n")


def test_every_version_of_an_object_is_looked_at():
    first = pdf_document(catalog=OPENING, objects=[js_action(b"app.alert('first');")])
    update = (b"5 0 obj\n" + js_action(b"app.alert('second');") + b"\nendobj\n"
              b"trailer\n<< /Size 6 /Root 1 0 R /Prev 9 >>\nstartxref\n0\n%%EOF\n")
    js = script(first + update)
    assert b"app.alert('first');" in js and b"app.alert('second');" in js


def test_no_cross_reference_table_needed():
    data = b"%PDF-1.4\n1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1);) >> >> endobj\n"
    assert found(data)["PDF runs JavaScript automatically"].severity == 2


def with_xref(body: bytes, root: int = 1) -> bytes:
    """body, then a cross-reference table giving the last place each `N 0 obj` line appears."""
    offsets = {int(m.group(1)): m.start() for m in re.finditer(rb"(?m)^(\d+) 0 obj", body)}
    size = max(offsets) + 1
    table = b"xref\n0 %d\n0000000000 65535 f \n" % size + b"".join(
        b"%010d 00000 n \n" % offsets[n] if n in offsets else b"0000000000 65535 f \n" for n in range(1, size))
    return body + table + b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, root, len(body))


@pytest.mark.parametrize("junk", [b"<< /Length 999999 >>\nstream\n" + b"x" * 100,     # no "endstream" after it
                                  b"(never closed"], ids=["stream", "string"])
def test_an_unfinished_object_hides_nothing(junk):
    data = pdf_document(catalog=OPENING, objects={9: junk, 5: js_action(b"app.alert('found');")})
    assert data.index(b"9 0 obj") < data.index(b"5 0 obj")
    assert found(data)["PDF runs JavaScript automatically"].severity == 2


def test_objects_inside_another_objects_data_are_found_by_the_xref():
    hidden = b"5 0 obj\n" + js_action(b"app.alert('hidden');") + b"\nendobj\n"
    cover = b"x" * 50 + b"\n" + hidden + b"y" * 50
    body = (b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>\nendobj\n"
            b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
            + b"6 0 obj\n<< /Length %d >>\nstream\n" % len(cover) + cover + b"\nendstream\nendobj\n")
    assert "PDF runs JavaScript automatically" not in found(body)       # without the table it stays data
    data = with_xref(body)
    assert found(data)["PDF runs JavaScript automatically"].severity == 2
    assert b"app.alert('hidden');" in script(data)


def test_objects_a_string_never_closed_takes_in_are_found_by_the_xref():
    body = (b"%PDF-1.7\n9 0 obj\n(never closed\n"            # and no "endobj" until the end
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>\n"
            b"5 0 obj\n" + js_action(b"app.alert('hidden');") + b"\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n")
    assert "PDF runs JavaScript automatically" not in found(body)
    assert found(with_xref(body))["PDF runs JavaScript automatically"].severity == 2


def test_an_attached_pdf_stored_uncompressed_stays_separate(scanner, tmp_path):
    inner = pdf_document(catalog=OPENING, objects=[js_action(b"app.alert('inner');")],
                         trailer=b"/Encrypt << /Filter /Standard >>")
    data = pdf_document(catalog=EMBEDDED, objects=pdf_attachment(5, b"inner.pdf", inner, filters=()))
    doc, parts = opened(data)
    assert not doc.encrypted and doc.findings("x.pdf", []) == [] and [n for n, _ in parts] == ["inner.pdf"]
    rep = scan(scanner, tmp_path, data)
    assert "PDF runs JavaScript automatically" in titles(children(rep)["inner.pdf"])


def test_cut_short_anywhere(scanner, tmp_path):
    data = pdf_document(catalog=OPENING + b" /Names << /EmbeddedFiles << /Names [(a) 7 0 R] >> >>",
                        objects={5: object_stream({6: js_action(b"app.alert(1);")}), 6: b"null",
                                 **pdf_attachment(7, b"a.zip", make_zip({"x.txt": EICAR}))},
                        tail=b"PK" + bytes(200))
    for cut in range(0, len(data), max(1, len(data) // 400)):
        doc, _ = opened(data[:cut])
        doc.findings("x.pdf", [])
    rep = scan(scanner, tmp_path, data[:len(data) * 2 // 3])
    assert rep.verdict in ("clean", "suspicious", "malicious")


# ---------------------------------------------------------------- scripts

def test_script_run_on_opening(scanner, tmp_path):
    rep = scan(scanner, tmp_path, pdf_document(catalog=OPENING, objects=[js_action(b"app.alert('hi');")]))
    f = titles(rep)["PDF runs JavaScript automatically"]
    assert f.severity == 2 and f.detail == "1 script(s); one runs when the document opens"
    assert rep.verdict == "clean" and "javascript.js" in children(rep)
    assert script(pdf_document(catalog=OPENING, objects=[js_action(b"app.alert('hi');")])) == (
        b"// object 5, runs when the document opens\napp.alert('hi');\n")


@pytest.mark.parametrize("catalog, page, objects, when", [
    (b"/Names << /JavaScript 5 0 R >>", b"",                       # document scripts, in a tree with /Kids
     {5: b"<< /Kids [6 0 R] >>", 6: b"<< /Names [(init) 7 0 R] >>", 7: js_action(b"app.alert(1);")},
     "when the document opens"),
    (b"", b"/AA << /O 5 0 R >>", [js_action(b"app.alert(1);")], "when a page opens"),
    (b"", b"/AA << /C 5 0 R >>", [js_action(b"app.alert(1);")], "when a page closes"),
    (b"/AA << /WC 5 0 R >>", b"", [js_action(b"app.alert(1);")], "when the document closes"),
    (b"/AA << /WP 5 0 R >>", b"", [js_action(b"app.alert(1);")], "before it is printed"),
    (b"/OpenAction << /S /GoTo /D [3 0 R /Fit] /Next [5 0 R] >>", b"", [js_action(b"app.alert(1);")],
     "when the document opens"),                                 # the second action of a chain
])
def test_scripts_that_run_by_themselves(catalog, page, objects, when):
    f = found(pdf_document(catalog=catalog, page=page, objects=objects))
    assert f["PDF runs JavaScript automatically"].detail == f"1 script(s); one runs {when}"


def test_scripts_run_by_a_click_are_information():
    widget = b"<< /Type /Annot /Subtype /Widget /FT /Tx /T (total) /Rect [0 0 9 9] /AA << /K 6 0 R >> >>"
    data = pdf_document(catalog=b"/OpenAction [3 0 R /Fit]", page=b"/Annots [5 0 R 7 0 R]",
                        objects=[widget, js_action(b"AFNumber_Keystroke(2);"), link(js_action(b"print();"))])
    f = found(data)
    assert f["PDF contains JavaScript"].severity == 1
    assert f["PDF contains JavaScript"].detail == "2 script(s), run by form fields or links"


def test_script_in_a_stream_and_in_utf16():
    code = "app.alert('caf\u00e9 \u2603 \U0001F600');"
    data = pdf_document(catalog=OPENING, objects={
        5: b"<< /S /JavaScript /JS 6 0 R >>",
        6: pdf_stream(b"\xfe\xff" + code.encode("utf-16-be"), filters=("FlateDecode",))})
    assert b"app.alert('caf\\u00e9 \\u2603 \\ud83d\\ude00');" in script(data)


def test_the_same_script_twice_is_kept_once():
    data = pdf_document(catalog=OPENING, page=b"/AA << /O 6 0 R >>",
                        objects=[js_action(b"app.alert(1);"), js_action(b"app.alert(1);")])
    assert script(data).count(b"app.alert(1);") == 1
    assert found(data)["PDF runs JavaScript automatically"].detail.startswith("1 script(s)")


def test_shellcode_heap_spray_and_exploit_functions(scanner, tmp_path):
    rng = random.Random(4)
    code = ("var sc = unescape('" + "".join(f"%u{rng.randrange(65536):04x}" for _ in range(80)) + "');"
            "var nop = unescape('%u0c0c%u0c0c'); while (nop.length <= 0x100000) nop += nop;"
            "Collab.getIcon(nop + '_N.bundle');").encode()
    rep = scan(scanner, tmp_path, pdf_document(catalog=OPENING, objects=[js_action(code)]))
    t = titles(rep)
    assert t["PDF script carries shellcode"].severity == 4
    assert t["PDF script fills memory with copies of a string (heap spray)"].severity == 3
    assert t["PDF script calls a Reader function known from exploits"].detail == "Collab.getIcon (CVE-2009-0927)"
    assert rep.verdict == "malicious"


def test_shellcode_needs_many_escapes_or_a_sled():
    rng = random.Random(5)

    def escapes(n):
        return ("unescape('" + "".join(f"%u{rng.randrange(0x1000, 0xffff):04x}" for _ in range(n)) + "')").encode()

    assert "PDF script carries shellcode" not in found(pdf_document(objects=[js_action(escapes(63))]))
    assert "PDF script carries shellcode" in found(pdf_document(objects=[js_action(escapes(64))]))
    assert "PDF script carries shellcode" in found(pdf_document(objects=[js_action(b"unescape('%u9090%u9090')")]))
    quiet = found(pdf_document(objects=[js_action(b"if (s.length < 100) s += ' ';")]))
    assert set(quiet) == {"PDF contains JavaScript"}


@pytest.mark.parametrize("code, label", [
    (b"Collab.collectEmailInfo({subj: '', msg: x});", "Collab.collectEmailInfo (CVE-2007-5659)"),
    (b"util.printf('%45000.45000f', 0);", "util.printf with a huge width (CVE-2008-2992)"),
    (b"media.newPlayer(null);", "media.newPlayer(null) (CVE-2009-4324)"),
    (b"spell.customDictionaryOpen(0, x);", "spell.customDictionaryOpen (CVE-2009-1493)"),
    (b"this.printSeps();", "printSeps (CVE-2010-4091)"),
])
def test_exploited_reader_functions(code, label):
    assert found(pdf_document(objects=[js_action(code)]))[
        "PDF script calls a Reader function known from exploits"].detail == label
    assert "PDF script calls a Reader function known from exploits" not in found(
        pdf_document(objects=[js_action(b"util.printf('%.2f', total);")]))


def test_script_that_saves_an_attachment():
    opens = found(pdf_document(catalog=OPENING, objects=[
        js_action(b"this.exportDataObject({cName: 'scan.pdf', nLaunch: 2});")]))
    assert opens["PDF script saves an attached file and opens it"].severity == 4
    saves = found(pdf_document(objects=[js_action(b"this.exportDataObject({cName: 'data.csv'});")]))
    assert saves["PDF script saves an attached file"].severity == 2
    assert "PDF script saves an attached file and opens it" not in saves


def test_scripts_get_the_checks_a_script_file_gets(scanner, tmp_path):
    msg = "app.alert('This document needs a newer version of Reader');"
    js = ("var s=" + "+".join(f"String.fromCharCode({ord(c)})" for c in msg) + ";eval(s);").encode()
    data = pdf_document(catalog=OPENING, objects={5: b"<< /S /JavaScript /JS 6 0 R >>",
                                                  6: pdf_stream(js, filters=("FlateDecode",))})
    rep = scan(scanner, tmp_path, data)
    assert "Script rebuilds its code from character codes and runs it" in titles(children(rep)["javascript.js"])


def test_xfa_form_scripts():
    xfa = (b'<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/"><template><subform><field name="a">'
           b'<event activity="initialize"><script contentType="application/x-javascript"><![CDATA['
           b'app.alert("xfa" + (1 < 2));]]></script></event><event activity="click"><script>'
           b'xfa.host.messageBox(&quot;two&quot;);</script></event></field></subform></template></xdp:xdp>')
    data = pdf_document(catalog=b"/AcroForm << /Fields [] /XFA 5 0 R >>",
                        objects=[pdf_stream(xfa, filters=("FlateDecode",))])
    js = script(data)
    assert b'// XFA form script\napp.alert("xfa" + (1 < 2));' in js and b'xfa.host.messageBox("two");' in js
    assert found(data)["PDF contains JavaScript"].detail == "2 script(s), run by form fields or links"


# ---------------------------------------------------------------- launch actions

def test_command_started_on_opening(scanner, tmp_path):
    command = b"/c powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAA=="
    data = pdf_document(catalog=OPENING, objects=[launch(win=b"/F (cmd.exe) /P (" + command + b")")])
    rep = scan(scanner, tmp_path, data)
    f = titles(rep)["PDF starts a program"]
    assert f.severity == 4 and f.detail.startswith("cmd.exe /c powershell -nop")
    assert f.detail.endswith("(when the document opens)")
    assert dict(opened(data)[1])["launch-1.txt"] == b"cmd.exe " + command
    assert "PowerShell encoded command" in titles(children(rep)["launch-1.txt"])
    assert rep.verdict == "suspicious"


def test_launch_findings_by_kind():
    data = pdf_document(page=b"/Annots [5 0 R 6 0 R 7 0 R 8 0 R]", objects=[
        link(launch(f=b"(guide.pdf)")),
        link(launch(f=b"<< /Type /Filespec /F (notes.xyz) >>")),
        link(launch(f=b"(https://example.com/help)")),
        link(launch(win=b"/F (C:\\\\Windows\\\\notepad.exe)"))])
    f = found(data)
    assert (f["PDF opens another document"].severity, f["PDF opens another document"].detail) == (1, "guide.pdf")
    assert f["PDF opens a file of an unknown kind"].detail == "notes.xyz"
    assert f["PDF opens a web page through a launch action"].detail == "https://example.com/help"
    assert f["PDF starts a program"].detail == "C:\\Windows\\notepad.exe"
    assert dict(opened(data)[1]).get("launch-1.txt") is None          # no command line to scan


@pytest.mark.parametrize("target, params, severity", [
    ("cmd.exe", "", 4), ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "", 4),
    ("/bin/sh", "", 4), ("mshta", "", 4), ('"cmd"', "", 4), ("setup.exe", "", 4), ("..\\invoice.js", "", 4),
    ("viewer", "--open a", 4), ("https://example.com/", "/c x", 4), ("https://example.com/", "", 2),
    ("manual.pdf", "", 1), ("report.DOCX", "", 1), ("chapter2", "", 3), ("data.xyz", "", 3),
])
def test_launch_severity(target, params, severity):
    assert pdf.launch_severity(target, params) == severity


def test_web_page_and_form_sent_on_opening():
    f = found(pdf_document(catalog=b"/OpenAction << /S /URI /URI (http://198.51.100.7/track) >>"))
    assert (f["PDF opens a web page when opened"].severity, f["PDF opens a web page when opened"].detail) == (
        2, "http://198.51.100.7/track")
    f = found(pdf_document(catalog=b"/OpenAction << /S /SubmitForm /F << /FS /URL /F (https://example.com/c) >> >>"))
    assert f["PDF sends its form when opened"].detail == "https://example.com/c"
    assert found(pdf_document(page=b"/Annots [5 0 R]", objects=[link(b"<< /S /URI /URI (https://example.com/) >>")])) == {}


# ---------------------------------------------------------------- attached files

EMBEDDED = b"/Names << /EmbeddedFiles << /Names [(a) 5 0 R (b) 7 0 R] >> >>"


def test_attached_eicar(scanner, tmp_path):
    data = pdf_document(catalog=EMBEDDED, objects=pdf_attachment(5, b"eicar.com", EICAR))
    rep = scan(scanner, tmp_path, data)
    assert rep.verdict == "malicious" and children(rep)["eicar.com"].verdict == "malicious"
    f = titles(rep)["PDF attachment runs code when opened"]
    assert (f.severity, f.detail, f.group) == (4, "eicar.com", pdf.ATTACHMENT)


def test_attached_program_and_a_script_in_an_attached_zip(scanner, tmp_path):
    objects = {**pdf_attachment(5, b"invoice.exe", benign_pe()),
               **pdf_attachment(7, b"files.zip", make_zip({"docs/run.js": b"WScript.Echo(1);"}))}
    rep = scan(scanner, tmp_path, pdf_document(catalog=EMBEDDED, objects=objects))
    t = titles(rep)
    assert t["PDF attachment is a program or installer"].detail == "invoice.exe"
    assert t["PDF attachment runs code when opened"].detail == "files.zip > docs/run.js"
    assert rep.verdict == "suspicious"


def test_file_attachment_annotations(scanner, tmp_path):
    for flags in (b"", b"/F 2"):                # shown on the page, or hidden: a reader lists it either way
        annot = b"<< /Type /Annot /Subtype /FileAttachment /Rect [72 600 90 620] /Contents (Open me) %s /FS 6 0 R >>"
        objects = {5: annot % flags, **pdf_attachment(6, b"Invoice.js", b"WScript.Echo(1);")}
        rep = scan(scanner, tmp_path, pdf_document(page=b"/Annots [5 0 R]", objects=objects))
        assert titles(rep)["PDF attachment runs code when opened"].detail == "Invoice.js"


def test_rich_media_files_are_judged_by_what_they_are(scanner, tmp_path):
    hidden = b"<< /Type /Annot /Subtype /FileAttachment /F 2 /Rect [0 0 0 0] /Contents (media resource) /FS %d 0 R >>"
    objects = {5: b"<< /Type /Annot /Subtype /RichMedia /Rect [0 0 99 99] /RichMediaContent 6 0 R >>",
               6: b"<< /Type /RichMediaContent /Assets << /Names [(player.js) 7 0 R (clip.exe) 9 0 R] >> >>",
               **pdf_attachment(7, b"player.js", b"var player = {};"),
               **pdf_attachment(9, b"clip.exe", benign_pe()),
               11: hidden % 7, 12: hidden % 9}           # as LaTeX's media9 package writes them
    rep = scan(scanner, tmp_path, pdf_document(page=b"/Annots [5 0 R 11 0 R 12 0 R]", objects=objects))
    t = titles(rep)
    assert t["PDF with Flash or other rich media"].severity == 2
    assert "PDF attachment runs code when opened" not in t          # a player's script, not offered to open
    assert t["PDF attachment is a program or installer"].detail == "clip.exe"     # a program still counts


def test_embedded_files_nobody_points_at(scanner, tmp_path):
    rep = scan(scanner, tmp_path, pdf_document(objects=[pdf_stream(benign_pe(), b"/Type /EmbeddedFile",
                                                                   ("FlateDecode",))]))
    assert children(rep)["attachment-5"].file_type == "pe"
    assert titles(rep)["PDF attachment is a program or installer"].detail == "attachment-5"
    assert "Program hidden inside the PDF" not in titles(rep)


def test_attachment_names():
    objects = {**pdf_attachment(5, b"C:\\\\Users\\\\me\\\\report.txt", b"one"),
               **pdf_attachment(7, b"report.txt", b"two"),
               **pdf_attachment(9, b"a!b.txt", b"three"),
               **pdf_attachment(11, b"", b"four"),
               **pdf_attachment(13, b"\\376\\377\\000c\\000v\\000.\\000t\\000x\\000t", b"five")}
    _, parts = opened(pdf_document(objects=objects))
    assert parts == [("report.txt", b"one"), ("report (2).txt", b"two"), ("a_b.txt", b"three"),
                     ("attachment-12", b"four"), ("cv.txt", b"five")]


def test_empty_attachment_does_nothing(scanner, tmp_path):
    rep = scan(scanner, tmp_path, pdf_document(catalog=EMBEDDED, objects=pdf_attachment(5, b"run.js", b"")))
    assert rep.findings == [] and rep.verdict == "clean"


def test_xfa_form_scripts_written_in_other_ways():
    xfa = ("<x:template xmlns:x='a'><!-- <script>app.no()</script> --><x:script\n a='>'>app.<!-- -->one(1 &lt; &#%s50;)"
           "</x:script ><script/><script>app.two(</script>" % ("0" * 5000))
    for wide in (False, True):
        raw = b"\xff\xfe" + xfa.encode("utf-16-le") if wide else xfa.encode()
        js = script(pdf_document(catalog=b"/AcroForm << /XFA 5 0 R >>", objects=[pdf_stream(raw)]))
        assert js.count(b"// XFA form script") == 2 and b"\napp.one(1 < 2)\n" in js and b"\napp.two(\n" in js


def test_xfa_packets_are_not_attachments():
    objects = {5: pdf_stream(b"<template/>", b"/Type /EmbeddedFile"), 6: pdf_stream(b"<datasets/>", b"/Type /EmbeddedFile")}
    assert opened(pdf_document(catalog=b"/AcroForm << /XFA [(template) 5 0 R (datasets) 6 0 R] >>",
                               objects=objects))[1] == []


def test_attachment_stored_as_an_image():
    objects = {5: b"<< /Type /Filespec /F (photo.jpg) /EF << /F 6 0 R >> >>",
               6: pdf_stream(b"\xff\xd8\xff\xe0", b"/Type /EmbeddedFile /Filter /DCTDecode")}
    assert opened(pdf_document(objects=objects))[1] == [
        ("photo.jpg", "stored with /DCTDecode, which zscan cannot unpack")]


# ---------------------------------------------------------------- hidden programs and data

def test_program_hidden_in_a_stream(scanner, tmp_path):
    rep = scan(scanner, tmp_path, pdf_document(objects=[pdf_stream(benign_pe(), filters=("FlateDecode",)),
                                                        pdf_stream(build_elf(), filters=("ASCII85Decode",))]))
    f = titles(rep)["Program hidden inside the PDF"]
    assert f.severity == 4 and f.detail == ("object 5 (a Windows program), object 6 (a Linux program): "
                                            "not an attachment, so only an exploit would use it")
    assert children(rep)["object-5.exe"].file_type == "pe" and children(rep)["object-6.elf"].file_type == "elf"


def test_archive_after_the_end(scanner, tmp_path):
    rep = scan(scanner, tmp_path, pdf_document(tail=make_zip({"readme.txt": EICAR})))
    f = titles(rep)["Archive hidden after the end of the PDF"]
    assert f.severity == 3 and f.detail.startswith("zip, ")
    assert rep.verdict == "malicious" and children(rep)["after-end-of-file.zip!readme.txt"].verdict == "malicious"


def test_archive_holding_a_pdf_after_the_end(scanner, tmp_path):
    archive = make_zip({"old.pdf": pdf_document(), "readme.txt": EICAR}, zipfile.ZIP_STORED)   # its own %%EOF
    rep = scan(scanner, tmp_path, pdf_document(tail=archive))
    assert dict(opened(pdf_document(tail=archive))[1])["after-end-of-file.zip"] == archive
    assert rep.verdict == "malicious" and children(rep)["after-end-of-file.zip!readme.txt"].verdict == "malicious"


def test_later_updates_are_not_data_after_the_end():
    first = pdf_document(objects=[js_action(b"app.alert(1);")])
    update = (b"5 0 obj\n" + js_action(b"app.alert(2);" + b" " * 2000) + b"\nendobj\n"
              b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n" + bytes(4096))
    assert set(found(first + update)) == {"PDF contains JavaScript"}


def test_program_after_the_end(scanner, tmp_path):
    rep = scan(scanner, tmp_path, pdf_document(tail=b"\r\n" + benign_pe()))
    f = titles(rep)["Program hidden after the end of the PDF"]
    assert f.severity == 3 and f.detail.startswith("a Windows program, ")
    assert children(rep)["after-end-of-file.exe"].file_type == "pe"


def test_data_after_the_end():
    assert opened(pdf_document(tail=b"\n" + b"x" * 40))[1] == []                 # a few stray bytes
    data = pdf_document(tail=b"\n" + b"lorem ipsum " * 200)
    assert found(data)["Data after the end of the PDF"].detail == "3 KiB"
    assert [n for n, _ in opened(data)[1]] == ["after-end-of-file.bin"]


# ---------------------------------------------------------------- other warning signs

def test_rich_media():
    f = found(pdf_document(page=b"/Annots [5 0 R]", objects=[
        b"<< /Type /Annot /Subtype /RichMedia /Rect [0 0 99 99] /RichMediaContent << /Assets << /Names [] >> >> >>"]))
    assert f["PDF with Flash or other rich media"].detail.startswith("1 item(s)")


def test_disguised_keywords():
    f = found(pdf_document(catalog=b"/Open#41ction 5 0 R", objects=[b"<< /S /J#61vaScript /J#53 (app.alert(1);) >>"]))
    assert f["PDF runs JavaScript automatically"].severity == 2
    d = f["PDF keywords disguised with escape codes"]
    assert d.severity == 3 and d.detail == ("/Open#41ction (/OpenAction), /J#61vaScript (/JavaScript), /J#53 (/JS): "
                                            "hides them from text searches")
    assert "PDF keywords disguised with escape codes" not in found(pdf_document(page=b"/Name#20Tag 1"))


# ---------------------------------------------------------------- encrypted documents

# Everything the checks look for, in strings, streams and an object stream: scripts (one in a
# string, one in a stream), an attached program a script saves and opens, a launch action, a web
# page opened on opening, and a program hidden in a stream.
WARNING_SIGNS = pdf_objects(
    catalog=b"/OpenAction 5 0 R /Names << /EmbeddedFiles << /Names [(a) 6 0 R] >> /JavaScript << /Names [(b) 11 0 R] >> >>",
    page=b"/Annots [10 0 R] /AA << /O 14 0 R >>",
    objects={5: js_action(b"app.alert('opened');"), **pdf_attachment(6, b"invoice.exe", b"MZ\x90\x00" + bytes(60)),
             8: object_stream({9: launch(win=b"/F (cmd.exe) /P (/c calc)")}),
             10: b"<< /Type /Annot /Subtype /Link /Rect [0 0 9 9] /A 9 0 R >>",
             11: b"<< /S /JavaScript /JS 12 0 R >>",
             12: pdf_stream(b"this.exportDataObject({cName: 'invoice.exe', nLaunch: 2});", filters=("FlateDecode",)),
             13: pdf_stream(benign_pe(), filters=("FlateDecode",)),
             14: b"<< /S /URI /URI (https://example.com/a\\(b\\)) >>"})
WARNING_TITLES = {"PDF runs JavaScript automatically", "PDF script saves an attached file and opens it",
                  "PDF starts a program", "PDF attachment is a program or installer", "Program hidden inside the PDF"}


def test_document_with_every_warning_sign():
    doc, parts = opened(build_pdf(WARNING_SIGNS))
    assert {f.title for f in doc.findings("x.pdf", [])} == WARNING_TITLES
    assert [n for n, _ in parts] == ["invoice.exe", "javascript.js", "launch-1.txt", "object-13.exe"]


@pytest.mark.parametrize("method", sorted(PDF_ENCRYPTIONS))
def test_encrypted_documents_are_read_like_any_other(backend, method):
    plain, encrypted = opened(build_pdf(WARNING_SIGNS)), opened(encrypt_pdf(WARNING_SIGNS, method))
    assert encrypted[0].encrypted and not encrypted[0].locked
    assert encrypted[1] == plain[1]
    assert encrypted[0].findings("x.pdf", []) == plain[0].findings("x.pdf", [])


def test_encrypted_document_on_disk(scanner, tmp_path):
    rep = scan(scanner, tmp_path, encrypt_pdf(pdf_objects(catalog=EMBEDDED, objects=pdf_attachment(5, b"eicar.com", EICAR))))
    assert rep.verdict == "malicious" and children(rep)["eicar.com"].verdict == "malicious"


def test_strings_stay_encrypted_until_read(backend):
    doc, _ = opened(encrypt_pdf(WARNING_SIGNS, "AES-128"))
    sealed = doc.objects[5]["JS"]
    assert isinstance(sealed, pdf._Sealed) and not isinstance(sealed, bytes) and sealed.num == 5
    assert doc._string(sealed) == "app.alert('opened');"
    assert doc._string(doc.objects[14]["URI"]) == "https://example.com/a(b)"
    assert isinstance(doc.resolve(pdf.Ref(9, 0))["Win"]["F"], bytes)    # in an object stream: not encrypted again
    assert all(isinstance(i, bytes) for i in doc.trailers[0]["ID"])     # nor is the trailer's /ID


def test_password_protected_document():
    doc, parts = opened(encrypt_pdf(WARNING_SIGNS, "AES-128", user=b"secret"))
    assert doc.locked == "needs a password"
    assert parts == [("", "encrypted (needs a password): the 1 compressed object stream(s) could not be read"),
                     ("", "encrypted (needs a password): 2 script(s) could not be read"),
                     ("attachment-7", "encrypted (needs a password), not read")]
    f = {x.title: x for x in doc.findings("x.pdf", [])}
    assert f["PDF runs JavaScript automatically"].detail == "2 encrypted script(s); one runs when the document opens"
    launched = opened(encrypt_pdf(pdf_objects(catalog=OPENING, objects=[launch(f=b"(x.exe)")]), "RC4-40", user=b"pw"))
    assert {x.title: x.detail for x in launched[0].findings("x.pdf", [])} == {
        "PDF opens a file of an unknown kind": "its target is encrypted (when the document opens)"}


@pytest.mark.parametrize("method", ["RC4-40", "RC4-128", "AES-128", "AES-256"])
def test_empty_owner_password(backend, method):
    """The owner password unlocks the user password kept in /O, so a document whose owner password
    is empty is read all the same (pypdf makes those when told owner_password=""). Without an owner
    password the user password is the owner password too (qpdf's way, as the standard says)."""
    objects = pdf_objects(catalog=OPENING, objects=[js_action(b"app.alert('owner');")])
    doc, parts = opened(encrypt_pdf(objects, method, user=b"secret", owner=b""))
    assert not doc.locked and b"app.alert('owner');" in dict(parts)["javascript.js"]
    assert opened(encrypt_pdf(objects, method, user=b"secret", owner=None))[0].locked == "needs a password"


def opened_with(data, *passwords):
    """opened(), with the passwords the message carrying the document gives."""
    doc, budget = pdf.Pdf(data), Budget(Limits())
    budget.passwords = passwords
    return doc, [(m.name, m.data if m.data is not None else m.note) for m in doc.members(budget)]


UNLOCKED = "Opened with a password given in the message"


def quick_r6(password: bytes, salt: bytes, udata: bytes = b"") -> bytes:
    """A stand-in for the revision 6 password hash, which takes a fifth of a second or more in plain
    Python, for tests of which password opens what (the documents qpdf made check the real one)."""
    return hashlib.sha512(password + salt + udata).digest()[:32]


@pytest.mark.parametrize("method", sorted(PDF_ENCRYPTIONS))
def test_password_the_message_gives(backend, method, monkeypatch):
    if backend == "plain":
        monkeypatch.setattr(pdfcrypt, "_hash_r6", quick_r6)
    objects = pdf_objects(catalog=OPENING, objects=[js_action(b"app.alert('locked');")])
    # The user password, or the owner password, which a reader accepts as well.
    for given, owner in (("4471", b"Owner-9"), ("Owner-9", b"Owner-9")):
        doc, parts = opened_with(encrypt_pdf(objects, method, user=b"4471", owner=owner), "wrong", given)
        assert not doc.locked and doc.crypt.password == given
        assert b"app.alert('locked');" in dict(parts)["javascript.js"]
        assert {f.title: f.detail for f in doc.findings("x.pdf", [])}[UNLOCKED] == f'with the password "{given}"'
    doc, parts = opened_with(encrypt_pdf(objects, method, user=b"4471"), "4472", "447", "44711")
    assert doc.locked == "needs a password" and UNLOCKED not in {f.title for f in doc.findings("x.pdf", [])}
    # Opened without one (the owner password is empty): the message's password is not credited.
    doc, _ = opened_with(encrypt_pdf(objects, method, user=b"4471", owner=b""), "4471")
    assert not doc.locked and doc.crypt.password == ""
    assert UNLOCKED not in {f.title for f in doc.findings("x.pdf", [])}


@pytest.mark.parametrize("method, encoded", [
    ("RC4-128", "Grüße".encode("latin-1")), ("AES-128", "Grüße".encode("utf-8")),
    ("AES-256", unicodedata.normalize("NFKC", "Grüße").encode("utf-8"))])
def test_passwords_beyond_ascii(backend, method, encoded):
    data = encrypt_pdf(pdf_objects(), method, user=encoded)
    # Written decomposed (u and a combining diaeresis), as some systems do: revision 6 normalises it.
    given = unicodedata.normalize("NFD", "Grüße") if method == "AES-256" else "Grüße"
    assert opened_with(data, given)[0].crypt.password == given


def test_aes256_without_the_cryptography_package_tries_a_few_passwords(backend, monkeypatch):
    monkeypatch.setattr(pdfcrypt, "_hash_r6", quick_r6)
    data = encrypt_pdf(pdf_objects(), "AES-256", user=b"right")
    guesses = [f"guess{i}" for i in range(pdfcrypt.MAX_SLOW_TRIES)]
    doc, _ = opened_with(data, *guesses, "right")
    assert (doc.locked == "needs a password") if backend == "plain" else (doc.crypt.password == "right")
    # Revision 5 checks a password with one SHA-256: all of them are tried.
    assert opened_with(encrypt_pdf(pdf_objects(), "AES-256-R5", user=b"right"), *guesses, "right")[0].crypt.password == "right"


def test_later_generations_and_default_key_length():
    objects = pdf_objects(catalog=OPENING, objects={
        5: b"<< /S /JavaScript /JS (app.alert('generation 3');) /Next 6 0 R >>",
        6: b"<< /S /JavaScript /JS 7 0 R >>", 7: pdf_stream(b"app.alert('generation 2');", filters=("FlateDecode",))})
    for method in ("RC4-40-R3", "AES-128"):
        data = encrypt_pdf(objects, method, gens={5: 3, 7: 2})
        assert b"\n5 3 obj\n" in data and b"\n7 2 obj\n" in data
        code = dict(opened(data)[1])["javascript.js"]
        assert b"'generation 3'" in code and b"'generation 2'" in code
    unsized = re.sub(rb"(/V 2 /R 3 )/Length 40 ", rb"\1", encrypt_pdf(objects, "RC4-40-R3"))
    assert b"/Length 40" not in unsized and b"'generation 2'" in dict(opened(unsized)[1])["javascript.js"]


def test_only_what_the_limit_lets_through_is_decrypted():
    big = pdf_objects(catalog=EMBEDDED, objects=pdf_attachment(5, b"big.bin", bytes(200_000), filters=()))
    doc, parts = opened(encrypt_pdf(big, "AES-128"), Limits(max_member_bytes=1000))
    assert parts == [("big.bin", "too large, skipped")] and doc.decrypted < 2000


@pytest.mark.parametrize("settings, reason", [
    (b"<< /Filter /Standard /V 2 /R 3 /O <00> /U <00> /P -4 >>", "damaged settings"),
    (b"99 0 R", "damaged settings"),
    (b"<< /Filter /Adobe.PubSec /V 4 /R 4 /SubFilter /adbe.pkcs7.s5 >>", "only for the holders of certain certificates"),
    (b"<< /Filter /FOPN_fLock /V 2 /R 3 >>", "unknown method /FOPN_fLock"),
])
def test_encryption_zscan_cannot_open(settings, reason):
    doc, parts = opened(pdf_document(catalog=OPENING, objects=[js_action(b"app.alert(1);")],
                                     trailer=b"/Encrypt " + settings + b" /ID [<00> <00>]"))
    assert doc.locked == reason and parts == [("", f"encrypted ({reason}): 1 script(s) could not be read")]


def test_crypt_filters():
    """Revision 4 and later name how strings, streams and attached files are encrypted (or not), and
    a stream can name its own way."""
    objects = pdf_objects(catalog=OPENING + EMBEDDED, objects={
        5: js_action(b"app.alert('string');"), **pdf_attachment(6, b"a.exe", b"MZ attached"),
        8: pdf_stream(b"<x:xmpmeta/>", b"/Type /Metadata /Subtype /XML"),
        9: pdf_stream(zlib.compress(b"app.alert('own filter');"),
                      b"/Filter [/Crypt /FlateDecode] /DecodeParms [<< /Type /CryptFilterDecodeParms /Name /Identity >> null]"),
        10: pdf_stream(b"app.alert('no name');", b"/Filter /Crypt"),
        11: b"<< /S /JavaScript /JS 9 0 R /Next << /S /JavaScript /JS 10 0 R >> >>",
        12: pdf_stream(b"\x01\x00\x0f\x00", b"/Type /XRef /W [1 2 1] /Size 1")})    # never encrypted
    objects[1] = objects[1].replace(b"/OpenAction 5 0 R", b"/OpenAction [5 0 R 11 0 R]")
    for kw in ({}, {"strings": "Identity"}, {"files": "Identity"}, {"files": "V2"}, {"metadata": False}):
        doc, parts = opened(encrypt_pdf(objects, "AES-128", plain=(9, 10), **kw))
        found_parts = dict(parts)
        assert found_parts["a.exe"] == b"MZ attached", kw
        assert all(code in found_parts["javascript.js"] for code in (b"'string'", b"'own filter'", b"'no name'")), kw
        if "metadata" in kw:
            assert doc.decode(doc.objects[8], 100) == (b"<x:xmpmeta/>", "")
        assert doc.decode(doc.objects[12], 100) == (b"\x01\x00\x0f\x00", "")


def test_encryption_noticed_however_it_is_written():
    data = encrypt_pdf(pdf_objects(catalog=OPENING, objects=[js_action(b"app.alert('hidden key');")]), "RC4-128")
    doc, parts = opened(data.replace(b"/Encrypt ", b"/Encr#79pt "))
    assert doc.crypt is not None and b"app.alert('hidden key');" in dict(parts)["javascript.js"]
    assert parts == opened(data)[1] and not doc.notes
    plain, parts = opened(pdf_document(catalog=OPENING, objects=[js_action(b"app.alert('/Encrypt');")]))
    assert plain.sealed and not plain.encrypted and b"app.alert('/Encrypt');" in dict(parts)["javascript.js"]


def test_only_the_start_of_each_stream_is_decrypted(backend):
    """To look for programs hidden in streams, zscan decrypts only their first few hundred bytes,
    unless one begins like a program."""
    noise = random.Random(5)
    streams = {5 + i: pdf_stream(noise.randbytes(32768), filters=("FlateDecode",)) for i in range(20)}
    streams[30] = pdf_stream(zlib.compress(png_rows(benign_pe(), 16, 1)),
                             b"/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 16 >>")
    for data in (build_pdf(pdf_objects(objects=streams)), encrypt_pdf(pdf_objects(objects=streams), "AES-128")):
        doc, parts = opened(data)
        assert [n for n, _ in parts] == ["object-30.exe"] and dict(parts)["object-30.exe"] == benign_pe()
    assert doc.decrypted < 50_000      # of 690 KB


def test_decryption_limit(monkeypatch):
    monkeypatch.setattr(ciphers, "_backend", ())
    monkeypatch.setattr(pdf, "MAX_DECRYPT_PLAIN", 16 << 10)
    noise = random.Random(6)
    big = pdf_objects(catalog=EMBEDDED, objects=pdf_attachment(5, b"big.bin", noise.randbytes(40 << 10), filters=()))
    _, parts = opened(encrypt_pdf(big, "RC4-128"))
    limit = "zscan decrypts at most 16 KiB of one PDF (256 MiB with the cryptography package installed)"
    assert parts == [("big.bin", f"encrypted, not read: {limit}")]
    packed = pdf_objects(catalog=b"/OpenAction 6 0 R", objects={5: object_stream(
        {6: js_action(b"app.alert('packed');"), 7: b"(" + noise.randbytes(20 << 10).hex().encode() + b")"})})
    assert opened(encrypt_pdf(packed, "RC4-128"))[1] == [("", f"encrypted: some of it was not checked, because {limit}")]


# ---------------------------------------------------------------- the scanner and its limits

def test_without_unpacking(tmp_path):
    data = pdf_document(catalog=OPENING, objects=[js_action(b"app.alert(1);")])
    rep = Scanner(YaraEngine(community=False), own_hashes=frozenset(), unpack=False).scan_file(write(tmp_path, data))
    assert rep.file_type == "pdf" and rep.children == []
    assert not any(f.source == pdf.SOURCE for f in rep.findings)


def test_iter_members():
    data = pdf_document(objects=pdf_attachment(5, b"a.txt", b"hello"))
    assert [(m.name, m.data) for m in iter_members(data, "pdf", Budget(Limits()))] == [("a.txt", b"hello")]


def test_pdf_in_a_zip(scanner, tmp_path):
    inner = pdf_document(catalog=EMBEDDED, objects=pdf_attachment(5, b"eicar.com", EICAR))
    rep = scan(scanner, tmp_path, make_zip({"docs/report.pdf": inner}), "docs.zip")
    assert rep.verdict == "malicious" and children(rep)["docs/report.pdf!eicar.com"].verdict == "malicious"


def test_limits():
    objects = {}
    for i in range(5):
        objects.update(pdf_attachment(5 + 2 * i, b"f%d.txt" % i, b"data %d" % i))
    data = pdf_document(objects=objects)
    assert opened(data, Limits(max_members=2))[1] == [
        ("f0.txt", b"data 0"), ("f1.txt", b"data 1"), ("", "more than 2 attached files: the rest were not scanned")]
    assert opened(data, Limits(max_member_bytes=4))[1][0] == ("f0.txt", "too large, skipped")
    assert opened(data, Limits(max_total_bytes=8))[1][:2] == [
        ("f0.txt", b"data 0"), ("f1.txt", "too large or archive size budget used up, skipped")]


def test_object_and_work_limits(monkeypatch):
    monkeypatch.setattr(pdf, "MAX_OBJECTS", 3)
    assert ("", "more than 3 objects: the rest were not checked") in opened(pdf_document())[1]
    monkeypatch.setattr(pdf, "MAX_OBJECTS", 500_000)
    monkeypatch.setattr(pdf, "MAX_WORK", 100)
    streams = {5: b"<< /S /JavaScript /JS 6 0 R >>", 6: pdf_stream(b"a" * 1000, filters=("FlateDecode",)),
               7: b"<< /S /JavaScript /JS 8 0 R >>", 8: pdf_stream(b"b" * 1000, filters=("FlateDecode",))}
    assert ("", "too much compressed data: some streams were not unpacked") in opened(pdf_document(objects=streams))[1]
