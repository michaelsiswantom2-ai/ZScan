"""Names and text from scanned files must not act on the terminal, or on a saved report.

A file, an archive's member or a certificate's signer can be named so that printing the name wipes
the warning it stands in, adds a line of its own, or reads backwards. Every report shows such
characters as escapes instead."""
import json
import os
import sys
import types
import unicodedata

import pytest

from zscan import autoruns, cli, cryptokeys, intel, processes, quarantine, scanner
from zscan.analysis import FileReport, Finding
from zscan.cli import main, render_text
from zscan.reports import shown

from samples import EICAR, make_zip

# Clears its line, starts another that looks like a verdict, and turns the reading direction.
ODD = "a\x1b[2K\rb\nCLEAN      score=  0  c\x9b1m\u202egpj.exe"
ODD_SHOWN = r"a\x1b[2K\rb\nCLEAN      score=  0  c\x9b1m\u202egpj.exe"
# Windows allows only the last of these tricks in the name of a file on disk.
ODD_FILE = ODD if os.name != "nt" else "a\u202egpj.exe"
ODD_FILE_SHOWN = ODD_SHOWN if os.name != "nt" else r"a\u202egpj.exe"


def acts(c: str) -> bool:
    """Control characters, line separators, and everything Unicode calls a bidirectional control.
    Halves of characters count too: Python has them for bytes that are no text, and can't print them."""
    return (unicodedata.category(c) in ("Cc", "Zl", "Zp", "Cs") or c in "\u061c\u200e\u200f"
            or unicodedata.bidirectional(c) in ("LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"))


def acting(text: str) -> list:
    return sorted({c for c in text if c != "\n" and acts(c)})


def test_exactly_the_characters_that_act_are_replaced():
    everything = "".join(map(chr, range(sys.maxunicode + 1)))
    assert set(everything) - set(shown(everything)) == {c for c in everything if acts(c)}


def test_how_they_are_shown():
    assert shown(ODD) == ODD_SHOWN
    assert shown("tab\t bell\x07 null\0 delete\x7f mark\u200f line\u2028 byte\udcff") == \
        r"tab\t bell\x07 null\x00 delete\x7f mark\u200f line\u2028 byte\udcff"
    ordinary = r"C:\x1b\ไทย رسالة 👩‍💻 naïve.txt"      # the backslash is the path's own
    assert shown(ordinary) == ordinary
    assert shown(None) == "None"                    # any value will do


# ------------------------------------------------------------ the text report

def report(**given) -> FileReport:
    """A report with something in every place that the text form shows."""
    v = dict(path="x.exe", file_type="pe", status="valid", signer="Acme", zone="internet",
             url="https://a.example", page="https://b.example", title="Something", detail="why",
             not_counted="signed", gap="part 2", error=None, skipped=None)
    v.update(given)
    return FileReport(path=v["path"], file_type=v["file_type"], error=v["error"], skipped=v["skipped"],
                      signature={"status": v["status"], "signer": v["signer"]},
                      origin={"zone": v["zone"], "downloaded_from": v["url"], "page": v["page"]},
                      findings=[Finding("test", v["title"], 5, v["detail"], not_counted=v["not_counted"])],
                      unscanned=[v["gap"]])


@pytest.mark.parametrize("place", ["path", "file_type", "status", "signer", "zone", "url", "page", "title",
                                   "detail", "not_counted", "gap", "error", "skipped"])
def test_every_place_in_the_text_report(place):
    plain = render_text(report(**{place: "PLAIN"}), True, False)
    assert "PLAIN" in plain
    assert render_text(report(**{place: ODD}), True, False) == plain.replace("PLAIN", ODD_SHOWN)


def test_colours_still_work():
    text = render_text(report(path=ODD, not_counted=""), False, True)
    assert text.startswith(cli.COLORS["malicious"] + "MALICIOUS " + cli.RESET)
    assert text.count("\x1b") == 2 and ODD_SHOWN in text


# ------------------------------------------------------------ whole runs

def run(capsys, *args) -> tuple:
    """(exit code, what went to the terminal), after checking that nothing in it acts."""
    capsys.readouterr()
    code = main(["--no-community", "--no-color", *map(str, args)])
    got = capsys.readouterr()
    assert acting(got.out) == [] and acting(got.err) == []
    return code, got.out, got.err


@pytest.mark.parametrize("form", ["text", "html", "json", "sarif"])
def test_a_name_inside_an_archive(tmp_path, capsys, form):
    (tmp_path / "a.zip").write_bytes(make_zip({ODD: EICAR}))
    code, out, _ = run(capsys, "--format", form, tmp_path)
    assert code == 2
    if form == "json":          # has escapes of its own: a program that reads it gets the real name
        assert json.loads(out)["files"][0]["members"][0]["path"].endswith("a.zip!" + ODD)
    elif form == "sarif":
        places = [r["locations"][0] for r in json.loads(out)["runs"][0]["results"]]
        names = {n["fullyQualifiedName"] for p in places for n in p.get("logicalLocations", [])}
        assert [n.split("a.zip")[1] for n in names] == ["!" + ODD]
    else:
        assert "a.zip!" + ODD_SHOWN in out


def test_a_file_name_cannot_wipe_its_own_warning(tmp_path, capsys):
    (tmp_path / ODD_FILE).write_bytes(EICAR)
    _, out, _ = run(capsys, tmp_path)
    [line] = [n for n in out.split("\n") if n.startswith("MALICIOUS")]
    assert line.endswith(ODD_FILE_SHOWN)
    assert not [n for n in out.split("\n") if n.startswith("CLEAN")]


def test_the_lists_after_a_scan(monkeypatch, capsys):
    root = os.path.abspath(os.sep)

    class Fake(scanner.Scanner):
        def iter_paths(self, target, on_error=None):
            on_error(PermissionError(13, "Permission denied", root + ODD))
            self.excluded.append(root + ODD)
            self.system_folders.append(root + ODD)
            return iter(())

        def scan_many(self, paths, jobs):
            yield from paths
            yield FileReport(path=root + ODD, error=scanner.CRASHED)
            yield FileReport(path=root + ODD, skipped=scanner.OWN_FILE)
            yield FileReport(path=os.path.join(root + ODD, "far.jpg"), skipped=scanner.CLOUD_ONLY)
    monkeypatch.setattr(cli, "Scanner", Fake)
    _, out, _ = run(capsys, "-q", root)
    lines = out.split("\n")
    for heading in ("Folders that could not be opened", "Files that crashed a scan worker",
                    "Skipped as ZScan's own files", "Cloud-only files", "Left out by --exclude",
                    "Left out as Linux system folders"):
        [n] = [n for n, line in enumerate(lines) if line.startswith(heading)]
        assert lines[n + 1].startswith("    " + root + ODD_SHOWN), heading


def test_progress_lines_and_missing_files(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "PROGRESS_EVERY", 0)
    (tmp_path / ODD_FILE).write_bytes(b"hello")
    _, _, err = run(capsys, "--progress", tmp_path)
    assert f"now at {tmp_path}{os.sep}{ODD_FILE_SHOWN}\n" in err
    code, _, err = run(capsys, tmp_path / "gone" / ODD_FILE)
    assert code == 3 and f"{ODD_FILE_SHOWN} does not exist" in err


def test_auto_start_entries(monkeypatch, capsys):
    monkeypatch.setattr(autoruns, "collect", lambda: [autoruns.Entry("Run: " + ODD, "powershell -enc SQBFAFgA " + ODD)])
    monkeypatch.setattr(autoruns.Entry, "findings", lambda self: [Finding("autorun", ODD, 4)])
    _, out, _ = run(capsys, "--autoruns")
    assert f"    Run: {ODD_SHOWN}\n        powershell -enc SQBFAFgA {ODD_SHOWN}\n        [HIGH] {ODD_SHOWN}\n" in out


def test_running_programs(tmp_path, monkeypatch, capsys):
    (tmp_path / ODD_FILE).write_bytes(EICAR)
    monkeypatch.setattr(processes, "collect", lambda: [
        processes.Proc(7, "x", str(tmp_path / ODD_FILE)), processes.Proc(8, ODD, error=ODD)])
    monkeypatch.setattr(processes.Proc, "findings", lambda self, signed=False: [Finding("process", ODD, 3, "in " + ODD)])
    _, out, _ = run(capsys, "--processes")
    place = f"{tmp_path}{os.sep}{ODD_FILE_SHOWN}"
    sign = f"        [MED ] {ODD_SHOWN}  (in {ODD_SHOWN})\n"
    assert f"          7  {place}\n{sign}        program found MALICIOUS: {place}\n" in out
    assert f"          8  {ODD_SHOWN}  ({ODD_SHOWN})\n{sign}" in out


def test_quarantine(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ZSCAN_HOME", str(tmp_path / "home"))
    folder = tmp_path / "in"
    folder.mkdir()
    place = f"{folder}{os.sep}{ODD_FILE_SHOWN}"
    for command, says in (("--restore", "restored to "),
                          ("--quarantine-delete", "deleted for good: the quarantined copy of ")):
        (folder / ODD_FILE).write_bytes(EICAR)
        assert f"    moved: {place}  [" in run(capsys, "-q", "--quarantine", folder)[1]
        [note] = quarantine.entries()
        assert run(capsys, command, note["id"])[1] == f"{says}{place}\n"
    monkeypatch.setattr(quarantine, "entries", lambda where=None: [
        {"id": "1", "quarantined_at": "today", "original_path": ODD, "findings": [ODD]}])
    assert run(capsys, "--quarantine-list")[1] == f"1  today  {ODD_SHOWN}\n    {ODD_SHOWN}\n"

    def refuse(*_args):
        raise quarantine.QuarantineError(ODD)
    monkeypatch.setattr(quarantine, "restore", refuse)
    assert run(capsys, "--restore", "1")[2] == f"error: {ODD_SHOWN}\n"


def test_watch(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ZSCAN_HOME", str(tmp_path / "home"))
    folder = tmp_path / "in"
    folder.mkdir()
    (folder / ODD_FILE).write_bytes(EICAR)
    rounds = iter(range(2))

    def fake_sleep(_seconds):
        if next(rounds, None) is None:
            raise KeyboardInterrupt
    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    code, out, _ = run(capsys, "--watch", "--scan-existing", "--quarantine", folder)
    assert code == 2
    # in the line about the file, the finding on its name and the line on quarantine
    assert out.count(ODD_FILE_SHOWN) == 3 and "quarantine: moved: " in out


def test_keys(tmp_path, monkeypatch, capsys):
    key = cryptokeys.Key("RSA", 512, ODD, where=ODD, curve=ODD, problems=[Finding("keys", ODD, 4, ODD)])
    monkeypatch.setattr(cryptokeys, "audit", lambda paths, every_file: ([key], 1))
    _, out, _ = run(capsys, "--keys", tmp_path / ODD)
    assert f"Crypto keys in {tmp_path}{os.sep}{ODD_SHOWN}: 1 keys" in out
    assert f"    {ODD_SHOWN}\n        {ODD_SHOWN}, RSA-512 ({ODD_SHOWN})\n        [HIGH] {ODD_SHOWN} ({ODD_SHOWN})\n" in out


def test_a_key_report_with_a_name_that_is_no_text(tmp_path, monkeypatch, capsys):
    """Linux allows any bytes in a name. Python keeps those that aren't text as half characters."""
    key = cryptokeys.Key("RSA", 512, "certificate", where="\udcff.pem", problems=[Finding("keys", "Short", 4)])
    monkeypatch.setattr(cryptokeys, "audit", lambda paths, every_file: ([key], 1))
    run(capsys, "--keys", "-o", tmp_path / "keys.txt", tmp_path)
    assert r"    \udcff.pem" in (tmp_path / "keys.txt").read_text(encoding="utf-8")


def test_answers_from_the_network(tmp_path, monkeypatch, capsys):
    def fail(*_args):
        raise OSError(ODD)
    monkeypatch.setattr(cli, "update_community", fail)
    monkeypatch.setattr(intel, "update_bazaar_list", fail)
    monkeypatch.setattr(cli, "update_models", fail)
    assert run(capsys, "--update", "--update-ml")[2].count(ODD_SHOWN) == 3
    monkeypatch.setattr(cli, "update_community", lambda pack: dict(pack=pack, rules=1, version=ODD, created=ODD))
    assert f"version {ODD_SHOWN} ({ODD_SHOWN})\n" in run(capsys, "--update")[1]

    class Online:
        sources = ["Test"]
        warnings = ["lookup failed: " + ODD]

        def lookup(self, sha256, worth_vt):
            return [Finding("intel", ODD, 4, ODD)]

        def save_cache(self):
            pass
    monkeypatch.setattr(intel, "OnlineIntel", Online)
    (tmp_path / "a.txt").write_bytes(b"hello")
    _, out, err = run(capsys, "--intel", tmp_path)
    assert f"warning: lookup failed: {ODD_SHOWN}\n" in err and f"[HIGH] {ODD_SHOWN}  ({ODD_SHOWN})\n" in out


def test_the_tools_that_check_the_model(tmp_path, monkeypatch, capsys):
    pytest.importorskip("numpy")
    from zscan.ml import evaluate, verify
    assert evaluate.describe_local([(ODD + "\udcff", 0.5)], 9)[-1] == f"  0.5000  {ODD_SHOWN}\\udcff"

    class Official:             # stands in for the official extractor, and never agrees
        def raw_features(self, data, pe):
            return None
    names = ("ByteEntropyHistogram", "ByteHistogram", "GeneralFileInfo", "StringExtractor")
    monkeypatch.setitem(sys.modules, "thrember", types.ModuleType("thrember"))
    monkeypatch.setitem(sys.modules, "thrember.features", types.SimpleNamespace(**dict.fromkeys(names, Official)))
    (tmp_path / ODD_FILE).write_bytes(b"hello world")
    assert verify.main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert f"  DIFFERENT {tmp_path}{os.sep}{ODD_FILE_SHOWN}: " in out and acting(out) == []
