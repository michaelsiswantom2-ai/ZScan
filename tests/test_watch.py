"""--watch: files are scanned once they arrive and stop changing."""
import json
import os

import pytest

from zscan import cli
from zscan.cli import main
from zscan.scanner import Scanner
from zscan.watch import Watcher
from zscan.yara_engine import YaraEngine

from samples import EICAR


def bump(p, data):
    """Write and move the modification time on, so a change shows even on coarse clocks."""
    p.write_bytes(data)
    st = os.stat(p)
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))


@pytest.fixture
def watcher_for(tmp_path):
    s = Scanner(YaraEngine(community=False))

    def make(**kw):
        return Watcher([tmp_path], s.iter_paths, **kw)
    return make


def test_only_new_files_and_only_once_they_settle(tmp_path, watcher_for):
    (tmp_path / "old.txt").write_text("already here")
    w = watcher_for()
    assert w.poll() == []
    new = tmp_path / "new.bin"
    new.write_bytes(b"part")
    assert w.poll() == []                 # just seen: maybe still downloading
    bump(new, b"part and more")
    assert w.poll() == []                 # still changing
    assert w.poll() == [new]              # unchanged for a round: scan it
    assert w.poll() == []                 # and only once
    bump(new, b"edited later")
    assert w.poll() == []
    assert w.poll() == [new]              # changed again: scanned again


def test_scan_existing_and_deleted_files(tmp_path, watcher_for):
    old = tmp_path / "old.txt"
    old.write_text("already here")
    w = watcher_for(scan_existing=True)
    assert w.poll() == []
    assert w.poll() == [old]
    old.unlink()
    assert w.poll() == []
    old.write_text("back again")
    w.poll()
    assert w.poll() == [old]


def test_cli_watch_reports_arrivals_as_json_lines(tmp_path, monkeypatch, capsys):
    watched = tmp_path / "Downloads"
    watched.mkdir()
    (watched / "before.txt").write_text("not scanned: was there before watching began")
    rounds = iter([lambda: (watched / "eicar.com").write_bytes(EICAR),
                   lambda: (watched / "notes.txt").write_text("fine"),
                   lambda: None, lambda: None])

    def fake_sleep(_seconds):
        step = next(rounds, None)
        if step is None:
            raise KeyboardInterrupt
        step()
    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    assert main(["--no-community", "--watch", "--json", "--interval", "0.1", str(watched)]) == 2
    captured = capsys.readouterr()
    lines = [json.loads(line) for line in captured.out.splitlines()]
    assert [(os.path.basename(d["path"]), d["verdict"]) for d in lines] == [
        ("eicar.com", "malicious"), ("notes.txt", "clean")]
    assert all("scanned_at" in d for d in lines)
    assert "2 file(s) scanned, 1 malicious" in captured.err


def test_cli_watch_text_and_report_file_left_out(tmp_path, monkeypatch, capsys):
    watched = tmp_path / "in"
    watched.mkdir()
    report = watched / "watch-log.txt"      # the log sits in the watched folder itself
    rounds = iter([lambda: (watched / "a.txt").write_text("hello"), lambda: None, lambda: None])

    def fake_sleep(_seconds):
        step = next(rounds, None)
        if step is None:
            raise KeyboardInterrupt
        step()
    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    assert main(["--no-community", "--no-color", "--watch", "-o", str(report), str(watched)]) == 0
    log = report.read_text(encoding="utf-8")
    assert "CLEAN" in log and "a.txt" in log and "watch-log" not in log


def test_watch_options_are_checked(tmp_path):
    for bad in (["--interval", "3"], ["--scan-existing"], ["--watch", "--format", "html"],
                ["--watch", "--interval", "0"]):
        with pytest.raises(SystemExit):
            main(["--no-community", *bad, str(tmp_path)])
