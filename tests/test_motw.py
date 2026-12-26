"""Mark of the Web: where a flagged file was downloaded from (Windows only for real files)."""
import sys

import pytest

from zscan import motw
from zscan.cli import main

from samples import EICAR

STREAM = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://mail.example.com/\r\nHostUrl=https://dl.example.net/invoice.zip\r\n"


def test_parse():
    assert motw.parse(STREAM) == {"zone": "internet", "page": "https://mail.example.com/",
                                  "downloaded_from": "https://dl.example.net/invoice.zip"}
    assert motw.parse("[ZoneTransfer]\nZoneId=2\n") == {"zone": "trusted sites"}
    assert motw.parse("nothing here") is None


@pytest.mark.parametrize("zone", ["--3", "\N{SUPERSCRIPT THREE}", "3" * 5000, "", "3.0"])
def test_zones_that_are_no_numbers(zone):
    """Whoever makes a file can write anything into this stream."""
    assert motw.parse(f"ZoneId={zone}\nHostUrl=https://192.0.2.1/a\n") == {"downloaded_from": "https://192.0.2.1/a"}


def test_never_reads_colon_names_elsewhere(tmp_path):
    if sys.platform == "win32":
        pytest.skip("Windows reads the real stream")
    (tmp_path / "a.exe:Zone.Identifier").write_text(STREAM)     # an ordinary file on Linux
    assert motw.read(str(tmp_path / "a.exe")) is None


@pytest.mark.skipif(sys.platform != "win32", reason="alternate data streams are an NTFS feature")
def test_flagged_download_shows_its_origin(tmp_path, capsys):
    f = tmp_path / "eicar.com"
    f.write_bytes(EICAR)
    with open(str(f) + ":Zone.Identifier", "w") as fh:
        fh.write(STREAM)
    clean = tmp_path / "notes.txt"
    clean.write_text("hello")
    with open(str(clean) + ":Zone.Identifier", "w") as fh:
        fh.write(STREAM)
    assert main([str(f), str(clean), "--no-community", "-v"]) == 2
    out = capsys.readouterr().out
    assert "from the internet: https://dl.example.net/invoice.zip  (page https://mail.example.com/)" in out
    assert out.count("from the internet") == 1      # clean files aren't looked up
