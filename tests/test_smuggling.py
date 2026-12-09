"""HTML smuggling: pages that carry a file as base64 for their script to save. Harmless samples."""
import base64
import random

import pytest

from zscan import smuggling
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import EICAR, benign_pe, make_zip


@pytest.fixture(scope="module")
def scanner():
    s = Scanner(YaraEngine(community=False))
    s.own_hashes = frozenset()
    return s


def scan(scanner, tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scanner.scan_file(p)


def page(payload: bytes, split: bool = False, save: bool = True) -> bytes:
    b64 = base64.b64encode(payload).decode()
    lit = '" +\n  "'.join(b64[i:i + 1000] for i in range(0, len(b64), 1000)) if split else b64
    js = (f'var d = atob("{lit}");\nvar u = new Uint8Array(d.length);\n'
          'for (var i = 0; i < d.length; i++) u[i] = d.charCodeAt(i);\n'
          'var b = new Blob([u], {type: "application/octet-stream"});\n')
    if save:
        js += 'var a = document.createElement("a"); a.href = URL.createObjectURL(b);\n' \
              'a.download = "Invoice.zip"; document.body.appendChild(a); a.click();\n'
    return f"<html><body><p>Loading your document...</p><script>\n{js}</script></body></html>".encode()


def zipped_eicar():
    return make_zip({"Invoice.pdf.com": EICAR, "readme.txt": random.Random(7).randbytes(3000)})


@pytest.mark.parametrize("split", [False, True])
def test_smuggled_zip_is_unpacked_and_scanned(scanner, tmp_path, split):
    rep = scan(scanner, tmp_path, "invoice.html", page(zipped_eicar(), split=split))
    assert "Web page builds a file in the browser and saves it (HTML smuggling)" in [f.title for f in rep.findings]
    assert [c.path.rsplit("!", 1)[-1] for c in rep.children] == ["smuggled-1.zip"]
    assert rep.verdict == "malicious"


def test_smuggled_program_in_svg(scanner, tmp_path):
    pe = benign_pe() + bytes(range(256)) * 8
    svg = (b'<svg xmlns="http://www.w3.org/2000/svg"><script><![CDATA[\n'
           + page(pe).split(b"<script>\n", 1)[1].split(b"</script>")[0] + b"]]></script></svg>")
    rep = scan(scanner, tmp_path, "image.svg", svg)
    assert [c.file_type for c in rep.children] == ["pe"]
    assert any(f.source == "smuggling" and f.severity == 4 for f in rep.findings)
    assert rep.verdict != "clean"


def test_page_that_only_embeds_a_file_is_low(scanner, tmp_path):
    rep = scan(scanner, tmp_path, "viewer.html", page(make_zip({"a.bin": random.Random(7).randbytes(3000)}), save=False))
    assert [(f.title, f.severity) for f in rep.findings if f.source == "smuggling"] == [
        ("Web page carries an encoded file", 2)]
    assert rep.verdict == "clean"


def test_images_and_fonts_are_not_payloads(scanner, tmp_path):
    png = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 20
    html = (b'<html><script>var x=1;</script><img src="data:image/png;base64,'
            + base64.b64encode(png) + b'"></html>')
    assert smuggling.payloads(html) == []
    rep = scan(scanner, tmp_path, "page.html", html)
    assert rep.children == [] and rep.verdict == "clean"
