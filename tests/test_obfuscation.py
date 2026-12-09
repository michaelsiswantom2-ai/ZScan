"""Obfuscated scripts. Harmless generated samples: the hidden text is only 'hello world'."""
import pytest

from zscan import obfuscation
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine


@pytest.fixture(scope="module")
def scanner():
    return Scanner(YaraEngine(community=False))


def titles(data):
    return [f.title for f in obfuscation.findings(data)]


MSG = "hello world, this is only a test of the scanner " * 2


def test_obfuscator_io_names():
    js = "".join(f"var _0x{i:04x}=_0x{i + 1:04x}[{i}];" for i in range(0, 60, 2)).encode()
    assert titles(js) == ["JavaScript obfuscated with _0x names (javascript-obfuscator style)"]


def test_fromcharcode_and_eval():
    js = ("eval(String.fromCharCode(" + ",".join(str(ord(c)) for c in MSG) + "));").encode()
    assert titles(js) == []                                    # one call with many codes: not counted twice
    js = ("var s=" + "+".join(f"String.fromCharCode({ord(c)})" for c in MSG) + ";eval(s);").encode()
    assert titles(js) == ["Script rebuilds its code from character codes and runs it"]


def test_vbscript_chr():
    vbs = ("x = " + " & ".join(f"Chr({ord(c)})" for c in MSG) + "\r\nExecute x\r\n").encode()
    assert titles(vbs) == ["Script builds its strings from Chr() character codes"]


def test_powershell_tricks():
    ps = ("$a = " + "+".join(f"[char]{ord(c)}" for c in MSG) + "\n").encode()
    assert titles(ps) == ["PowerShell builds its strings from [char] codes"]
    ps = b"N`e`w-O`b`j`e`c`t a; I`E`X b; i`n`v`o`k`e c; D`o`w`n d; S`t`a`r`t e"
    assert titles(ps) == ["PowerShell keywords broken up with backticks"]
    ps = b"""$x = ("{2}{0}{1}{3}" -f 'l','o','he','!'); $y = ("{1}{0}{2}{3}" -f 'a','b','c','d'); $z = ('{0}{1}{2}{3}' -f 1,2,3,4)"""
    assert titles(ps) == ["PowerShell strings reassembled with -f format pieces"]


def test_ordinary_code_is_quiet():
    js = b"function add(a, b) { return a + b; }\nconsole.log(String.fromCharCode(65));\n" * 50
    ps = b"Get-ChildItem -Path C:\\Temp | Where-Object { $_.Length -gt 1kb } # `n newline\n" * 20
    assert titles(js) == [] and titles(ps) == []


def test_tricks_count_once(scanner, tmp_path):
    ps = ("$a = " + "+".join(f"[char]{ord(c)}" for c in MSG) + "\nI`E`X $a; N`e`w x; S`t`a`r`t y; I`n`v z; G`e`t w\n")
    p = tmp_path / "update.ps1"
    p.write_text(ps)
    rep = scanner.scan_file(p)
    assert len([f for f in rep.findings if f.source == "obfuscation"]) == 2
    assert rep.score == 15 and rep.verdict == "suspicious"
