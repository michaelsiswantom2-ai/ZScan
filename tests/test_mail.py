"""Saved email: .eml and .emlx messages, mbox mailboxes, Outlook .msg files and winmail.dat. Every
message is built here (see the mail builders in samples.py); the only "malware" is EICAR."""
import base64
import random
import re
import time

import pytest

from zscan import analysis, mail
from zscan.archives import Budget, Limits, iter_members
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import (EICAR, build_doc_with_macros, build_eml, build_mbox, build_msg, build_tnef, compress_rtf,
                     encrypt_pdf, encrypt_zip, locked_zip, mail_message, make_zip, mapi_props, msg_tree, ole10_native,
                     pdf_attachment, pdf_objects, vba_source)

RTF_EXAMPLE = bytes.fromhex("2d0000002b0000004c5a4675f1c5c7a703000a007263706731323542320af32068656c090020627705b06c"
                            "647d0a800fa0")         # the example in [MS-OXRTFCP]


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False), own_hashes=frozenset())


def scan(scanner, tmp_path, data, name="message.eml"):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def opened(data, kind=None, limits=None):
    """(the Mail object, [(member name, data or note)])."""
    box = mail.Mail(data, kind or mail.kind(data, analysis.detect_type(data)))
    parts = [(m.name, m.data if m.data is not None else m.note) for m in box.members(Budget(limits or Limits()))]
    return box, parts


def names(data, kind=None):
    return [n for n, _ in opened(data, kind)[1]]


def titles(rep):
    return {f.title: f for f in rep.findings}


def children(rep):
    return {c.path.split("!", 1)[1]: c for c in rep.iter_tree() if c is not rep}


# ---------------------------------------------------------------- recognising saved mail

def test_saved_mail_is_recognised():
    eml = build_eml()
    assert analysis.detect_type(eml) == "text" and mail.kind(eml, "text") == "email"
    assert mail.kind(build_eml(crlf=True), "text") == "email"
    assert mail.kind(build_mbox([eml, eml]), "text") == "mbox"
    assert mail.kind(str(len(eml)).encode() + b"\n" + eml + b"<?xml version='1.0'?><plist/>", "text") == "email"
    msg = build_msg()
    assert analysis.detect_type(msg) == "ole" and mail.kind(msg, "ole") == "msg"
    assert analysis.detect_type(build_tnef()) == "tnef"
    # Non-ASCII text makes a message "data" rather than "text"; it is still one.
    utf8 = build_eml(subject="Rechnung für Dezember", text="Grüße aus Köln " * 50)
    assert mail.kind(utf8, analysis.detect_type(utf8)) == "email"


@pytest.mark.parametrize("junk", [";", "; ", "a, ", ". ", "\\", "(", "(a) ", "; x=y", '; x="; \\\\"', "; x*1*=%41", "=?utf-8?q?a?= ", "\n x",
                                  "; charset=a", "; name*7=b", "[", "\xe9", "x@y.z,"])
def test_long_header_fields(junk):
    """Python's own functions take hours for some fields with a megabyte. What matters in them is still found."""
    more, begun = junk * (400_000 // len(junk)), time.process_time()
    message = (f"From: a@example.com, {more}\nTo: {more}\nSubject: Offer {more}\nMIME-Version: 1.0\n"
               f'Content-Type: multipart/mixed; x=y{more}; boundary="b;b"; z="1"{more}\n\n--b;b\nContent-Type: text/plain{more}\n\n'
               f"Hello\n--b;b\nContent-Type: application/octet-stream; x=y{more}\nContent-Transfer-Encoding: base64 {more}\n"
               f'Content-Disposition: attachment; x=y{more}; FileName = "a;\\"b.js"; z="1"{more}\n\ndmFyIGE7\n--b;b--\n')
    box, parts = opened(message.encode("latin-1"), "email")
    assert parts == [("body.txt", b"Hello"), ('a;"b.js', b"var a;")]
    assert box.subject.startswith("Offer ") and box.sender.startswith("a@example.com")
    assert time.process_time() - begun < 10


def test_long_parameters():
    """The beginning and the end of a name are kept: it is the ending that counts."""
    for name in (f'filename="{"a" * 100_000}.js"', "; ".join(f"filename*{i}={'a' * 40}" for i in range(20_000)) + '; filename*20000=".js"'):
        message = build_eml(attachments=[("x.bin", b"var a;")])
        assert b'filename="x.bin"' in message
        [_, (found, data)] = opened(message.replace(b'filename="x.bin"', name.encode()))[1]
        assert found.startswith("aaaa") and data == b"var a;", found


def test_a_message_with_the_fewest_fields_mail_programs_accept():
    assert mail.kind(b"From: a@example.com\nTo: b@example.com\nSubject: hi\n\nHello there\n", "text") == "email"
    assert mail.kind(b"Received: from mx.example.com\nMessage-ID: <1@x>\n\nHello there\n", "text") == "email"


@pytest.mark.parametrize("text", [
    b"from: build\nto: deploy\ndate: 2026-12-16\nsubject: release\n\nsteps:\n  - make\n",   # YAML keys
    b"Metadata-Version: 2.1\nName: tool\nVersion: 1.0\nSummary: A tool\nAuthor: Someone\n\nLong text\n",
    b"Package: tool\nVersion: 1.0\nMaintainer: Someone <a@example.com>\nDescription: A tool\n",
    b"HTTP/1.1 200 OK\nContent-Type: text/html\nDate: Wed, 16 Dec 2026 09:30:00 GMT\n\n<html></html>\n",
    b"From here on, the notes are about the release.\nSubject: none\n\nMore notes\n",
    b"Subject: a note to self\n\nThat is all there is to it, really.\n",
    b"To: Do list\nFrom: me\n\nmilk\n",                 # two fields, nothing else a message has
    b"Date: 2026-12-16\nTitle: Notes\nTags: work\n\nToday...\n",
    "Abstract: Özet\nCc: Diğer Alıcılar\nChapter: Bölüm\nSubject: İlgili\nTo: Alıcı\n".encode(),  # pandoc
    b"From: someone\nThis line is not a header field\nSubject: x\nTo: y\n\n",
])
def test_text_that_is_not_mail(text):
    assert mail.kind(text, "text") == ""


def test_office_files_are_not_outlook_items():
    doc = build_doc_with_macros({"Module1": vba_source("Sub AutoOpen()\r\nEnd Sub\r\n")})
    assert mail.kind(doc, "ole") == ""
    # The Outlook class id alone is not enough: the property streams must be there.
    from samples import build_cfb
    assert mail.kind(build_cfb({"Data": b"x" * 5000}, root_clsid=mail.MSG_CLSID), "ole") == ""
    assert mail.kind(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 2000, "ole") == ""


def test_outlook_item_without_the_class_id():
    """Some programs that write .msg files leave the class id out; the property streams still tell."""
    assert mail.kind(build_msg(clsid=b"\0" * 16), "ole") == "msg"


# ---------------------------------------------------------------- .eml and mbox

def test_bodies_and_attachments_are_members():
    data = build_eml(html="<p>Please see the <b>invoice</b>.</p>",
                     attachments=[("invoice.pdf", b"%PDF-1.4 stand-in", "application/pdf")])
    box, parts = opened(data)
    assert parts == [("body.txt", b"Please see the attached invoice.\n"),
                     ("body.html", b"<p>Please see the <b>invoice</b>.</p>\n"),
                     ("invoice.pdf", b"%PDF-1.4 stand-in")]
    assert box.attachments == ["invoice.pdf"]
    assert (box.subject, box.sender) == ("Invoice 4471", "Accounts <billing@example.com>")


def test_encoded_names_are_decoded():
    js = base64.b64encode(b"Rechnung.js").decode()
    raw = (b"From: a@example.com\r\nTo: b@example.com\r\nSubject: =?utf-8?q?Rechnung_f=C3=BCr_Dezember?=\r\n"
           b"Date: Wed, 16 Dec 2026 09:30:00 +0700\r\nMIME-Version: 1.0\r\n"
           b"Content-Type: multipart/mixed; boundary=XX\r\n\r\n"
           b"--XX\r\nContent-Type: text/plain\r\n\r\nHallo\r\n"
           b"--XX\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n"
           b"Content-Disposition: attachment; filename=\"=?utf-8?b?" + js.encode() + b"?=\"\r\n\r\n"
           + base64.b64encode(b"WScript.Echo(1)") + b"\r\n"
           b"--XX\r\nContent-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n"
           b"Content-Disposition: attachment; filename*=utf-8''inv%C3%B6ice%21%0A.zip\r\n\r\n"
           + base64.b64encode(make_zip({"a.txt": b"x"})) + b"\r\n--XX--\r\n")
    box, parts = opened(raw)
    assert [n for n, _ in parts] == ["body.txt", "Rechnung.js", "invöice_.zip"]     # "!" and controls go
    assert parts[1][1] == b"WScript.Echo(1)"
    assert box.subject == "Rechnung für Dezember"


def test_forwarded_messages_are_opened_in_place():
    deepest = mail_message(subject="Docs", attachments=[("readme.txt", b"hello")])
    middle = mail_message(subject="Fwd: Docs", text="see below", attachments=[deepest])
    box, parts = opened(build_eml(attachments=[("a.pdf", b"%PDF-1.4"), middle]))
    assert [n for n, _ in parts] == ["body.txt", "a.pdf", "Fwd: Docs.eml/body.txt", "Fwd: Docs.eml/Docs.eml/body.txt",
                                     "Fwd: Docs.eml/Docs.eml/readme.txt"]
    assert box.attachments == ["a.pdf", "Fwd: Docs.eml/Docs.eml/readme.txt"]
    assert box.messages == 3


def test_messages_nested_too_deep():
    inner = mail_message(subject="0")
    for i in range(1, mail.MAX_NESTING + 3):
        inner = mail_message(subject=str(i), attachments=[inner])
    parts = opened(inner.as_bytes())[1]
    assert parts[-1][1] == "messages nested too deep, not opened"
    assert len([n for n, _ in parts if n.endswith("body.txt")]) == mail.MAX_NESTING + 1


def test_parts_without_names_get_one():
    msg = mail_message(attachments=[("", b"\x89PNG\r\n\x1a\n" + b"\0" * 50, "image/png"),
                                    ("", b"\0\1\2", "application/x-unknown")])
    msg.add_attachment("BEGIN:VCALENDAR\nEND:VCALENDAR\n", subtype="calendar", disposition="inline")
    assert names(msg.as_bytes()) == ["body.txt", "part-1.png", "part-2.bin", "body.ics"]


def test_same_names_are_kept_apart():
    data = build_eml(attachments=[("a.txt", b"1"), ("A.txt", b"2"), ("a.txt", b"3"), ("body.txt", b"4")])
    assert names(data) == ["body.txt", "a.txt", "A (2).txt", "a (3).txt", "body (2).txt"]


def test_apple_mail_emlx():
    eml = build_eml(attachments=[("tool.dmg", b"koly stand-in")])
    emlx = (str(len(eml)).encode() + b"        \n" + eml
            + b'<?xml version="1.0"?>\n<plist version="1.0"><dict><key>flags</key><integer>8590195713</integer>'
              b"</dict></plist>\n")
    assert names(emlx) == ["body.txt", "tool.dmg"]


def test_mailbox():
    messages = [build_eml(subject="one", text="From the desk of the CEO"), build_eml(subject="two", attachments=[
        ("x.iso", b"\0" * 100)]), build_eml(subject="three", crlf=True)]
    box, parts = opened(build_mbox(messages))
    assert box.kind == "mbox" and box.messages == 3
    assert [n for n, _ in parts] == ["message-1/body.txt", "message-2/body.txt", "message-2/x.iso",
                                     "message-3/body.txt"]
    assert parts[0][1] == b">From the desk of the CEO\n"       # left as the mailbox stores it


def test_git_patches_are_mailboxes_and_still_read_line_by_line(scanner, tmp_path):
    patch = (b"From 3f2a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c Mon Sep 17 00:00:00 2001\n"
             b"From: Dev <dev@example.com>\nDate: Wed, 16 Dec 2026 09:30:00 +0700\n"
             b"Subject: [PATCH] Add clean-up step\n\n---\n cleanup.bat | 1 +\n\n"
             b"diff --git a/cleanup.bat b/cleanup.bat\n+vssadmin.exe delete shadows /all /quiet\n-- \n2.43.0\n")
    rep = scan(scanner, tmp_path, patch, "0001-add-clean-up-step.patch")
    assert rep.file_type == "mbox" and rep.verdict == "suspicious"
    assert children(rep)["message-1/body.txt"].verdict == "suspicious"


def test_winmail_dat_and_outlook_items_sent_as_attachments_are_opened_in_place():
    tnef = build_tnef(attachments=[("report.pdf", b"%PDF-1.4")])
    item = build_msg(subject="Old", attachments=[("setup.exe", b"MZ" + b"\0" * 64)])
    box, parts = opened(build_eml(attachments=[("winmail.dat", tnef, "application/ms-tnef"),
                                               ("Old.msg", item, "application/vnd.ms-outlook")]))
    assert [n for n, _ in parts] == ["body.txt", "winmail.dat/body.txt", "winmail.dat/report.pdf",
                                     "Old.msg/body.txt", "Old.msg/setup.exe"]
    assert box.attachments == ["winmail.dat/report.pdf", "Old.msg/setup.exe"]


def test_damaged_structure_is_read_as_far_as_it_goes():
    no_boundary = (b"From: a@example.com\nTo: b@example.com\nSubject: x\nDate: Wed, 16 Dec 2026 09:30:00 +0700\n"
                   b"MIME-Version: 1.0\nContent-Type: multipart/mixed\n\nWScript.Echo(1)\n")
    assert opened(no_boundary)[1] == [("body.txt", b"WScript.Echo(1)\n")]
    bad_base64 = build_eml(attachments=[("a.bin", b"\1" * 300)]).replace(b"AQEB", b"A@E*", 3)
    assert [n for n, _ in opened(bad_base64)[1]] == ["body.txt", "a.bin"]
    assert opened(build_eml()[:150])[1] == []           # cut off inside the header: nothing to scan


# ---------------------------------------------------------------- Outlook .msg

def test_outlook_item():
    data = build_msg(html="<p>Please see the invoice.</p>", rtf=b"{\\rtf1\\ansi Please see the invoice.}",
                     attachments=[("invoice.pdf", b"%PDF-1.4 stand-in"), ("setup.exe", b"MZ" + b"\0" * 5000)])
    box, parts = opened(data)
    assert [n for n, _ in parts] == ["body.txt", "body.html", "body.rtf", "invoice.pdf", "setup.exe"]
    assert dict(parts)["body.rtf"] == b"{\\rtf1\\ansi Please see the invoice.}"
    assert dict(parts)["setup.exe"] == b"MZ" + b"\0" * 5000          # a big one, outside the mini stream
    assert (box.subject, box.sender) == ("Invoice 4471", "Accounts <billing@example.com>")


def test_outlook_item_with_8_bit_strings():
    box, parts = opened(build_msg(ansi=True, subject="Café", attachments=[("menu.pdf", b"%PDF")]))
    assert box.subject == "Café" and [n for n, _ in parts] == ["body.txt", "menu.pdf"]


def test_items_files_and_links_attached_to_an_outlook_item():
    inner = msg_tree(top=False, subject="RE: Order", attachments=[("order.js", b"WScript.Echo(1)")])
    data = build_msg(attachments=[
        ("RE: Order", inner),
        ("Package", {"\x01Ole10Native": ole10_native("run.bat", b"@echo off\r\necho hello\r\n"),
                     "\x01CompObj": b"\1" * 80}),
        ("Chart", {"CONTENTS": b"\0" * 100}),
        ("Budget.xlsx", None)])
    box, parts = opened(data)
    assert parts == [("body.txt", b"Please see the attached invoice."),
                     ("RE: Order.msg/body.txt", b"Please see the attached invoice."),
                     ("RE: Order.msg/order.js", b"WScript.Echo(1)"),
                     ("run.bat", b"@echo off\r\necho hello\r\n"),
                     ("Chart", "an embedded object of another kind, not scanned"),
                     ("Budget.xlsx", "not attached: a link to a file stored elsewhere")]
    assert box.attachments == ["RE: Order.msg/order.js", "run.bat", "Chart", "Budget.xlsx"]
    assert box.messages == 2


# ---------------------------------------------------------------- winmail.dat

def test_winmail_dat():
    inner = build_tnef(subject="Fwd", attachments=[("deep.hta", b"<hta:application/>")])
    data = build_tnef(html="<p>hi</p>", rtf=b"{\\rtf1 hi}", attachments=[
        ("report.pdf", b"%PDF-1.4"), ("Rechnung März.vbs", b"MsgBox 1", "short"), ("only.txt", b"prop", "binary"),
        ("Object", b"\xd0\xcf\x11\xe0 stand-in", "object"), ("Fwd", inner, "message")])
    box, parts = opened(data, "tnef")
    assert parts == [("body.txt", b"Please see the attached invoice."), ("body.html", b"<p>hi</p>"),
                     ("body.rtf", b"{\\rtf1 hi}"), ("report.pdf", b"%PDF-1.4"), ("Rechnung März.vbs", b"MsgBox 1"),
                     ("only.txt", b"prop"), ("Object", b"\xd0\xcf\x11\xe0 stand-in"),
                     ("Fwd.msg/body.txt", b"Please see the attached invoice."), ("Fwd.msg/deep.hta", b"<hta:application/>")]
    assert box.subject == "Invoice 4471" and box.messages == 2


def test_winmail_dat_cut_off():
    data = build_tnef(attachments=[("a.txt", b"first"), ("b.txt", b"x" * 1000)])
    parts = opened(data[:-500], "tnef")[1]
    assert parts == [("body.txt", b"Please see the attached invoice."), ("a.txt", b"first"),
                     ("b.txt", "its content is missing"),
                     ("", "Outlook attachment bundle is cut off; the rest is not scanned")]


def test_mapi_property_lists():
    named = (b"\x1f\x00\x01\x80" + bytes(16) + b"\x01\x00\x00\x00" + b"\x06\x00\x00\x00" + "Key".encode("utf-16-le")
             + b"\0\0" + b"\x01\x00\x00\x00\x08\x00\x00\x00" + "val\0".encode("utf-16-le"))
    numbered = b"\x03\x00\x02\x80" + bytes(16) + b"\x00\x00\x00\x00" + b"\x05\x00\x00\x00" + b"\x07\x00\x00\x00"
    raw = mapi_props([(0x0003, 0x0E07, 1), (0x001E, 0x0037, "Subject"), (0x0102, 0x1013, b"<p>")])
    raw = (struct_count(6) + raw[4:] + named + numbered
           + b"\x1f\x10\x01\x3a" + b"\x02\x00\x00\x00" + b"\x04\x00\x00\x00a\0\0\0" + b"\x04\x00\x00\x00b\0\0\0")
    props = mail.mapi_properties(raw)
    assert props[0x0037] == "Subject" and props[0x1013] == b"<p>" and props[0x8001] == "val"
    assert props[0x3A01] == ["a", "b"]
    assert mail.mapi_properties(raw + b"\x99\x00\x02\x00") == props       # an unknown type ends the list
    assert mail.mapi_properties(raw[:-6]) == {k: v for k, v in props.items() if k != 0x3A01}
    assert mail.mapi_properties(b"") == {}


def struct_count(n):
    return n.to_bytes(4, "little")


# ---------------------------------------------------------------- compressed RTF

def test_compressed_rtf():
    assert mail.decompress_rtf(RTF_EXAMPLE) == b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n"
    for text in (b"", b"{\\rtf1 x}", b"{\\rtf1 " + random.Random(1).randbytes(20_000) + b"}"):
        assert mail.decompress_rtf(compress_rtf(text)) == text
    stored = (len(b"{\\rtf1 x}") + 12).to_bytes(4, "little") + (9).to_bytes(4, "little") + b"MELA" + bytes(4)
    assert mail.decompress_rtf(stored + b"{\\rtf1 x}") == b"{\\rtf1 x}"
    assert mail.decompress_rtf(b"not compressed rtf at all") is None
    assert mail.decompress_rtf(compress_rtf(b"y" * 5000), limit=100) == b"y" * 100
    assert mail.decompress_rtf(RTF_EXAMPLE[:30]) == b"{\\rtf1\\ansi\\ansicpg1252"   # cut off: as far as it goes


# ---------------------------------------------------------------- what an attachment is

@pytest.mark.parametrize("name,file_type,severity", [
    ("invoice.js", "text", 4), ("Invoice.PDF.lnk", "lnk", 4), ("report.hta", "text", 4), ("help.chm", "chm", 4),
    ("run.bat", "text", 4), ("addin.xll", "pe", 4), ("invoice.js.", "text", 4), ("C:\\x\\a.vbs", "text", 4),
    ("photo", "lnk", 4), ("setup.exe", "pe", 3), ("photo.jpg", "pe", 3), ("setup.msi", "ole", 3),
    ("tool.pkg", "xar", 3), ("app.dmg", "data", 3), ("disk.iso", "iso", 3), ("disk.img", "udf", 3),
    ("notes.one", "onenote", 3), ("connect.rdp", "text", 3), ("open.url", "text", 3), ("q.iqy", "text", 3),
    ("page.html", "text", 2), ("image.svg", "text", 2),
    ("invoice.pdf", "pdf", 0), ("report.docx", "zip", 0), ("photo.jpg", "data", 0), ("archive.zip", "zip", 0),
    ("invite.ics", "text", 0), ("", "data", 0)])
def test_classify(name, file_type, severity):
    assert mail.classify(name, file_type)[0] == severity


# ---------------------------------------------------------------- warning signs, as scanned

def test_eicar_in_an_attachment_makes_the_message_malicious(scanner, tmp_path):
    for name, data in [("a.eml", build_eml(attachments=[("readme.txt", EICAR)])),
                       ("a.msg", build_msg(attachments=[("readme.txt", EICAR)])),
                       ("winmail.dat", build_tnef(attachments=[("readme.txt", EICAR)])),
                       ("Inbox", build_mbox([build_eml(), build_eml(attachments=[("readme.txt", EICAR)])]))]:
        rep = scan(scanner, tmp_path, data, name)
        assert rep.verdict == "malicious", name
        assert [c.verdict for c in rep.children if c.path.endswith("readme.txt")] == ["malicious"]


def test_risky_attachments(scanner, tmp_path):
    data = build_eml(attachments=[("Invoice.js", b"var total = 1;"), ("setup.exe", b"MZ" + b"\0" * 64),
                                  ("a.html", b"<p>hi</p>"), ("b.html", b"<p>hi</p>"), ("c.htm", b"<p>hi</p>"),
                                  ("d.svg", b"<svg/>"), ("invoice.pdf", b"%PDF-1.4")])
    rep = scan(scanner, tmp_path, data)
    t = titles(rep)
    assert t["Email attachment runs code when opened"].severity == 4
    assert t["Email attachment is a program or installer"].severity == 3
    assert t["Email attachment is a web page"].detail == "a.html, b.html, c.htm and 1 more"
    assert t["Email message"].detail == ("from Accounts <billing@example.com>; subject Invoice 4471; "
                                         "7 attachment(s)")
    assert rep.verdict == "suspicious" and rep.score == 35      # what a message carries counts once


def test_files_inside_an_attached_archive(scanner, tmp_path):
    zipped = make_zip({"docs/Invoice.pdf.js": b"var total = 1;", "docs/readme.txt": b"hello"})
    rep = scan(scanner, tmp_path, build_eml(attachments=[("Invoice.zip", zipped)]))
    assert titles(rep)["Email attachment runs code when opened"].detail == "Invoice.zip > docs/Invoice.pdf.js"
    nested = make_zip({"inner.zip": make_zip({"doc_notice.js": b"var total = 1;"})})
    rep = scan(scanner, tmp_path, build_eml(attachments=[("Notice.zip", nested)]))
    assert titles(rep)["Email attachment runs code when opened"].detail == "Notice.zip > inner.zip > doc_notice.js"
    rep = scan(scanner, tmp_path, build_eml(attachments=[("Photos.zip", make_zip({"a.jpg": b"\xff\xd8\xff"}))]))
    assert not any(f.title.startswith("Email attachment") for f in rep.findings)


def test_empty_attachments_are_not_judged_by_name(scanner, tmp_path):
    rep = scan(scanner, tmp_path, build_eml(attachments=[("AUTOEXEC.BAT", b""), ("a.zip", make_zip({"b.js": b""}))]))
    assert rep.verdict == "clean" and not any(f.title.startswith("Email attachment") for f in rep.findings)


def test_broken_characters_in_names_are_replaced():
    raw = (b"From: a@example.com\nTo: b@example.com\nSubject: caf\xe9\nDate: Wed, 16 Dec 2026 09:30:00 +0700\n"
           b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=XX\n\n--XX\n"
           b"Content-Type: text/plain\nContent-Disposition: attachment; filename=\"caf\xe9.txt\"\n\nhello\n--XX--\n")
    box, parts = opened(raw)
    assert [n.encode("utf-8") for n, _ in parts] == ["caf\ufffd.txt".encode("utf-8")]
    assert box.findings("x", [])[0].detail.encode("utf-8")      # printable, whatever the parser made of it
    assert mail._clean("caf\udce9.txt!x") == "caf?.txt_x" and mail._short("caf\udce9") == "caf?"


LANGUAGES = {   # how a message gives the password, and the password
    "Password: 4471": "4471", "The password is Inv-4471": "Inv-4471", "Archive password = 4471": "4471",
    "PW: abc123": "abc123", "The password for the zip file is 4471": "4471", "Passwort: 4471": "4471",
    "Das Kennwort lautet 4471": "4471", "Mot de passe : 4471": "4471", "La contraseña es 4471": "4471",
    "A senha é 4471": "4471", "Wachtwoord: 4471": "4471", "Hasło: 4471": "4471", "Пароль: 4471": "4471",
    "密码：4471": "4471", "密碼是4471": "4471", "パスワードは4471": "4471", "비밀번호: 4471": "4471",
    "รหัสผ่านคือ 4471": "4471", "Şifre: 4471": "4471", "Kata sandi: 4471": "4471", "Mật khẩu: 4471": "4471"}
UNLOCKED = "Attachment locked with a password the message gives"
GIVEN = "Archive attached with its password in the message"


@pytest.mark.parametrize("text", LANGUAGES)
def test_attachment_opened_with_the_password_in_the_message(scanner, tmp_path, text):
    locked = encrypt_zip({"invoice.com": EICAR}, LANGUAGES[text], "aes256")
    rep = scan(scanner, tmp_path, build_eml(text=f"Hello,\n\nThe documents are attached. {text}\n",
                                            attachments=[("docs.zip", locked)]))
    assert rep.verdict == "malicious" and children(rep)["docs.zip!invoice.com"].verdict == "malicious"
    assert titles(rep)[UNLOCKED].detail == "docs.zip: opened with it and scanned"
    assert GIVEN not in titles(rep)
    archive = children(rep)["docs.zip"]
    assert titles(archive)["Opened with a password given in the message"].detail == (
        f'1 member(s), e.g. invoice.com, with the password "{LANGUAGES[text]}", and scanned')
    assert not archive.unscanned


@pytest.mark.parametrize("method", ["classic", "aes128", "aes256"])
def test_each_kind_of_zip_encryption(scanner, tmp_path, method):
    locked = encrypt_zip({"invoice.com": EICAR, "readme.txt": b"see the invoice"}, "Inv-4471", method)
    rep = scan(scanner, tmp_path, build_eml(text="Password: Inv-4471.", attachments=[("docs.zip", locked)]))
    assert rep.verdict == "malicious" and UNLOCKED in titles(rep)
    assert children(rep)["docs.zip!readme.txt"].verdict == "clean"


def test_wrong_or_no_password(scanner, tmp_path):
    locked = encrypt_zip({"invoice.com": EICAR}, "4471", "classic")
    for text in ("Password: 9999", "The password follows by text message."):
        rep = scan(scanner, tmp_path, build_eml(text=text, attachments=[("docs.zip", locked)]))
        assert rep.verdict != "malicious" and UNLOCKED not in titles(rep)
        assert set(children(rep)) == {"body.txt", "docs.zip"}
        assert children(rep)["docs.zip"].unscanned == ["1 password-protected member(s) could not be opened"]
        # A message that gives a password with an archive that needs one is still a sign.
        assert (GIVEN in titles(rep)) == text.startswith("Password:")


def test_password_found_in_html_bodies_too(scanner, tmp_path):
    data = build_eml(text="See below", html="<p>Password: <b>4471</b></p>",
                     attachments=[("docs.zip", encrypt_zip({"invoice.com": EICAR}, "4471"))])
    rep = scan(scanner, tmp_path, data)
    assert rep.verdict == "malicious" and UNLOCKED in titles(rep)


def test_password_given_in_a_part_after_the_attachment(scanner, tmp_path):
    zipped = base64.encodebytes(encrypt_zip({"invoice.com": EICAR}, "4471")).decode()
    raw = ("From: a@example.com\nTo: b@example.com\nSubject: Invoice\nDate: Wed, 16 Dec 2026 09:30:00 +0700\n"
           "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=XX\n\n"
           "--XX\nContent-Type: application/zip\nContent-Disposition: attachment; filename=docs.zip\n"
           f"Content-Transfer-Encoding: base64\n\n{zipped}\n"
           "--XX\nContent-Type: text/plain\n\nThe password is 4471\n--XX--\n").encode()
    rep = scan(scanner, tmp_path, raw)
    assert rep.verdict == "malicious" and UNLOCKED in titles(rep)


def test_passwords_stay_with_their_message(scanner, tmp_path):
    locked = encrypt_zip({"invoice.com": EICAR}, "4471")
    # In a mailbox, the password one message gives is not tried on another's attachments...
    box = build_mbox([build_eml(text="Password: 4471"), build_eml(text="Hello", attachments=[("a.zip", locked)])])
    rep = scan(scanner, tmp_path, box, "inbox.mbox")
    assert rep.verdict != "malicious" and UNLOCKED not in titles(rep)
    box = build_mbox([build_eml(text="Hello"), build_eml(text="Password: 4471", attachments=[("a.zip", locked)])])
    assert scan(scanner, tmp_path, box, "inbox.mbox").verdict == "malicious"
    # ...nor on a file next to the message in an archive.
    rep = scan(scanner, tmp_path, make_zip({"a.eml": build_eml(text="Password: 4471"), "b.zip": locked}), "mail.zip")
    assert rep.verdict != "malicious"
    rep = scan(scanner, tmp_path, make_zip({"a.eml": build_eml(text="Password: 4471", attachments=[("b.zip", locked)])}),
               "mail.zip")
    assert rep.verdict == "malicious"


def test_password_reaches_into_forwarded_messages_and_nested_archives(scanner, tmp_path):
    inner = mail_message(text="Here it is.", attachments=[("docs.zip", encrypt_zip({"invoice.com": EICAR}, "4471"))])
    rep = scan(scanner, tmp_path, build_eml(text="Forwarding this. Password: 4471", attachments=[inner]))
    assert rep.verdict == "malicious"
    nested = encrypt_zip({"inner.zip": encrypt_zip({"invoice.com": EICAR}, "4471", "classic")}, "4471", "aes128")
    rep = scan(scanner, tmp_path, build_eml(text="Password: 4471", attachments=[("docs.zip", nested)]))
    assert rep.verdict == "malicious" and children(rep)["docs.zip!inner.zip!invoice.com"].verdict == "malicious"
    assert titles(rep)[UNLOCKED].detail == "docs.zip: opened with it and scanned"
    # A locked archive inside one that isn't locked.
    plain = make_zip({"inner.zip": encrypt_zip({"invoice.com": EICAR}, "4471")})
    rep = scan(scanner, tmp_path, build_eml(text="Password: 4471", attachments=[("docs.zip", plain)]))
    assert rep.verdict == "malicious" and titles(rep)[UNLOCKED].detail == "docs.zip: opened with it and scanned"
    # A saved message attached as a file, which is scanned as a file of its own.
    saved = build_eml(text="See attached.", attachments=[("docs.zip", encrypt_zip({"invoice.com": EICAR}, "4471"))])
    rep = scan(scanner, tmp_path, build_eml(text="Password: 4471", attachments=[
        ("saved.eml", saved, "application/octet-stream")]))
    assert children(rep)["saved.eml"].file_type == "email" and rep.verdict == "malicious"


def test_outlook_item_with_the_password(scanner, tmp_path):
    item = build_msg(body="Password: 4471", attachments=[("docs.zip", encrypt_zip({"invoice.com": EICAR}, "4471"))])
    rep = scan(scanner, tmp_path, item, "invoice.msg")
    assert rep.verdict == "malicious" and UNLOCKED in titles(rep)


@pytest.mark.parametrize("method", ["RC4-128", "AES-128", "AES-256"])
def test_pdf_locked_with_the_password_in_the_message(scanner, tmp_path, method):
    objects = pdf_objects(catalog=b"/Names << /EmbeddedFiles << /Names [(a) 5 0 R] >> >>",
                          objects=pdf_attachment(5, b"invoice.com", EICAR))
    locked = encrypt_pdf(objects, method, user=b"4471")
    rep = scan(scanner, tmp_path, build_eml(text="Your statement is attached. Password: 4471",
                                            attachments=[("statement.pdf", locked)]))
    assert rep.verdict == "malicious" and children(rep)["statement.pdf!invoice.com"].verdict == "malicious"
    assert titles(children(rep)["statement.pdf"])["Opened with a password given in the message"].detail == (
        'with the password "4471"')
    assert titles(rep)[UNLOCKED].detail == "statement.pdf: opened with it and scanned"


def test_a_password_hint_is_not_a_password(scanner, tmp_path):
    """Banks send statements locked with the customer's date of birth and say so; nothing in the
    message opens them, so nothing is made of it."""
    locked = encrypt_pdf(pdf_objects(), "AES-256", user=b"01021990")
    rep = scan(scanner, tmp_path, build_eml(text="Your password is your date of birth (DDMMYYYY).",
                                            attachments=[("statement.pdf", locked)]))
    assert UNLOCKED not in titles(rep) and GIVEN not in titles(rep)
    assert rep.verdict == "clean"


def test_passwords_taken_from_the_text():
    assert mail.passwords(["Password: 4471. Call me.", "pw: 4471", "Passwort: x1"]) == ("4471.", "4471")
    assert mail.passwords(["The password is 'Inv-4471'!", "Password: “x-9”."]) == ("Inv-4471", "x-9")
    assert mail.passwords([f"Password: secret{i}\n" for i in range(20)]) == tuple(f"secret{i}" for i in range(8))
    assert mail.passwords(["I'll send the password separately."]) == ()
    assert mail.passwords(["Password: ab!"]) == ("ab!",)        # two letters are not a password


@pytest.mark.parametrize("text", [
    "I'll send you the password separately.", "Use the bypass: north gate", "Passenger: John Smith",
    "Compass: north", "Your passport: ready", "Password-protected, as agreed."])
def test_no_password_given(text):
    assert not mail._PASSWORD.search(text)


def test_password_without_a_locked_archive_is_not_a_sign(scanner, tmp_path):
    for data in (build_eml(text="Password: 4471", attachments=[("docs.zip", make_zip({"a.txt": b"x"}))]),
                 build_eml(text="Hello", attachments=[("docs.zip", locked_zip({"a.txt": b"x"}))])):
        rep = scan(scanner, tmp_path, data)
        assert GIVEN not in titles(rep) and UNLOCKED not in titles(rep)


def test_smuggling_page_in_the_body(scanner, tmp_path):
    zipped = make_zip({"Invoice.pdf.com": EICAR, "readme.txt": random.Random(7).randbytes(3000)})
    b64 = base64.b64encode(zipped).decode()
    page = (f'<html><body><script>var d = atob("{b64}"); var u = new Uint8Array(d.length);'
            'for (var i = 0; i < d.length; i++) u[i] = d.charCodeAt(i);'
            'var a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([u]));'
            'a.download = "Invoice.zip"; a.click();</script></body></html>')
    rep = scan(scanner, tmp_path, build_eml(html=page))
    assert rep.verdict == "malicious"
    assert children(rep)["body.html"].verdict == "malicious"


def test_ordinary_mail_stays_clean(scanner, tmp_path):
    msg = mail_message(subject="Team lunch on Friday", html="<p>See you at <b>noon</b>!</p>",
                       attachments=[("menu.pdf", b"%PDF-1.4 stand-in"), ("map.png", b"\x89PNG\r\n\x1a\n" + bytes(64))])
    msg.add_attachment("BEGIN:VCALENDAR\nEND:VCALENDAR\n", subtype="calendar", disposition="inline")
    for name, data in [("lunch.eml", msg.as_bytes()), ("lunch.msg", build_msg(subject="Team lunch", attachments=[
            ("menu.pdf", b"%PDF-1.4 stand-in")])), ("winmail.dat", build_tnef(attachments=[("menu.pdf", b"%PDF")]))]:
        rep = scan(scanner, tmp_path, data, name)
        assert rep.verdict == "clean", (name, [(f.title, f.detail) for f in rep.findings])
        assert [f.severity for f in rep.findings] == [1]


def test_long_attachments_do_not_look_like_base64_blobs(scanner, tmp_path):
    """The message is read part by part, so the base64 text of an attachment is not a finding."""
    rep = scan(scanner, tmp_path, build_eml(attachments=[("photo.jpg", random.Random(3).randbytes(20_000))]))
    assert rep.verdict == "clean" and "Large base64 blob" not in titles(rep)


def test_outlook_item_still_gets_the_document_checks(scanner, tmp_path):
    rep = scan(scanner, tmp_path, build_msg(attachments=[("setup.exe", b"MZ" + b"\0" * 64)]), "a.msg")
    assert rep.file_type == "ole"
    assert {"Email message", "Email attachment is a program or installer"} <= set(titles(rep))


def test_without_unpacking_the_message_is_read_as_text(tmp_path):
    rep = Scanner(YaraEngine(community=False), own_hashes=frozenset(), unpack=False).scan_file(
        _write(tmp_path, build_eml(attachments=[("readme.txt", EICAR)])))
    assert rep.file_type == "email" and rep.children == []
    assert not any(f.source == "mail" for f in rep.findings)


def _write(tmp_path, data, name="message.eml"):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_message_in_a_zip_in_a_message(scanner, tmp_path):
    inner = build_eml(subject="Inner", attachments=[("readme.txt", EICAR)])
    rep = scan(scanner, tmp_path, build_eml(attachments=[("mail.zip", make_zip({"saved/Inner.eml": inner}))]))
    assert rep.verdict == "malicious"
    assert children(rep)["mail.zip!saved/Inner.eml"].file_type == "email"


# ---------------------------------------------------------------- limits and damage

def test_limits():
    many = build_eml(attachments=[(f"{i}.txt", b"x") for i in range(30)])
    parts = opened(many, limits=Limits(max_members=10))[1]
    assert len(parts) == 11 and parts[-1] == ("", "only the first 10 parts scanned")
    big = build_eml(attachments=[("big.bin", b"\1" * 5000), ("small.exe", b"MZ")])
    box, parts = opened(big, limits=Limits(max_member_bytes=1000))
    assert parts[1] == ("big.bin", "too large or archive size budget used up, skipped")
    assert box.attachments == ["big.bin", "small.exe"]      # still judged by name
    item = build_msg(attachments=[("big.bin", b"\1" * 5000)])
    assert opened(item, limits=Limits(max_member_bytes=1000))[1][-1] == ("big.bin", "too large, skipped")


def test_budget_is_shared_with_the_rest_of_the_scan():
    budget = Budget(Limits(max_total_bytes=3000))
    budget.take(2500)
    out = list(mail.Mail(build_eml(attachments=[("a.bin", b"\1" * 1000)]), "email").members(budget))
    assert [(m.name, m.note) for m in out] == [("body.txt", None),
                                               ("a.bin", "too large or archive size budget used up, skipped")]


def test_iter_members_opens_mail_too():
    data = build_eml(attachments=[("a.txt", b"x")])
    assert [m.name for m in iter_members(data, "email", Budget(Limits()))] == ["body.txt", "a.txt"]


def test_unreadable_outlook_item():
    data = bytearray(build_msg(attachments=[("a.txt", b"x" * 5000)]))
    data[0x30:0x34] = (999).to_bytes(4, "little")        # the directory is nowhere to be found
    parts = mail.Mail(bytes(data), "msg").members(Budget(Limits()))
    assert [m.note for m in parts][-1].startswith("unreadable from here on")


@pytest.mark.parametrize("seed", range(6))
def test_damaged_messages_never_stop_the_scan(seed, scanner, tmp_path):
    rng = random.Random(seed)
    zipped = make_zip({"a.js": b"var a;"})
    for data, name in [(build_eml(html="<p>x</p>", attachments=[("a.zip", zipped), mail_message()]), "a.eml"),
                       (build_msg(rtf=b"{\\rtf1 x}", attachments=[("a.zip", zipped), ("i", msg_tree(top=False))]),
                        "a.msg"),
                       (build_tnef(rtf=b"{\\rtf1 x}", attachments=[("a.zip", zipped)]), "winmail.dat"),
                       (build_mbox([build_eml(), build_eml(attachments=[("a.zip", zipped)])]), "Inbox")]:
        damaged = bytearray(data)
        for _ in range(rng.randrange(1, 40)):
            damaged[rng.randrange(len(damaged))] = rng.randrange(256)
        for sample in (bytes(damaged), data[:rng.randrange(len(data))]):
            for kind in ("email", "mbox", "msg", "tnef"):
                box = mail.Mail(sample, kind)
                list(box.members(Budget(Limits())))
                box.findings("x", [])
            scan(scanner, tmp_path, sample, name)


def test_mbox_message_limit(monkeypatch):
    monkeypatch.setattr(mail, "MAX_MESSAGES", 3)
    parts = opened(build_mbox([build_eml(subject=str(i)) for i in range(5)]))[1]
    assert parts[-1] == ("", "only the first 3 messages scanned") and len(parts) == 4


def test_names_cannot_fake_the_member_path(scanner, tmp_path):
    rep = scan(scanner, tmp_path, build_eml(attachments=[("a.zip!evil.exe", b"MZ")]))
    assert [c.path.split("!", 1)[1] for c in rep.children] == ["body.txt", "a.zip_evil.exe"]
    assert re.search(r"!", rep.children[1].path.split("!", 1)[1]) is None
