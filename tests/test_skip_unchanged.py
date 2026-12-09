"""--skip-unchanged: clean, unchanged files are not read again; anything else is."""
import json
import os

import pytest

from zscan import seen as seen_mod
from zscan.cli import main

from samples import EICAR


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("ZSCAN_HOME", str(tmp_path / "home"))
    d = tmp_path / "data"
    d.mkdir()
    (d / "a.txt").write_text("hello")
    (d / "b.txt").write_text("world")
    (d / "eicar.com").write_bytes(EICAR)
    return d


def run(capsys, *args):
    code = main(["--no-community", "--json", "--skip-unchanged", *map(str, args)])
    return code, json.loads(capsys.readouterr().out)


def test_second_scan_skips_clean_unchanged_files(home, capsys):
    code, first = run(capsys, home)
    assert code == 2 and first["summary"]["unchanged_not_read"] == 0
    code, second = run(capsys, home)
    assert code == 2                                   # the flagged file is read again every time
    assert second["summary"]["unchanged_not_read"] == 2
    assert [os.path.basename(f["path"]) for f in second["files"]] == ["eicar.com"]


def test_a_change_means_a_rescan(home, capsys):
    run(capsys, home)
    (home / "a.txt").write_bytes(EICAR[:5] + b"x" * 63)      # same size, new content
    st = os.stat(home / "a.txt")
    os.utime(home / "a.txt", ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    _, second = run(capsys, home)
    assert sorted(os.path.basename(f["path"]) for f in second["files"]) == ["a.txt", "eicar.com"]


@pytest.mark.skipif(os.name == "nt", reason="ctime is the creation time on Windows")
def test_restored_modification_time_is_still_noticed(home, capsys):
    run(capsys, home)
    p = home / "b.txt"
    st = os.stat(p)
    p.write_text("WORLD")                                   # same size
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))        # and the old modification time
    _, second = run(capsys, home)
    assert "b.txt" in [os.path.basename(f["path"]) for f in second["files"]]


def test_new_rules_or_options_mean_a_full_rescan(home, tmp_path, capsys):
    run(capsys, home)
    _, again = run(capsys, "--no-unpack", home)
    assert again["summary"]["unchanged_not_read"] == 0
    rules = tmp_path / "r.yar"
    rules.write_text('rule t { strings: $a = "zzz" condition: $a }')
    _, again = run(capsys, "-r", rules, home)
    assert again["summary"]["unchanged_not_read"] == 0


def test_old_entries_and_intel_are_not_trusted(home, capsys, monkeypatch):
    run(capsys, home)
    monkeypatch.setattr(seen_mod, "MAX_AGE_DAYS", -1)
    _, again = run(capsys, home)
    assert again["summary"]["unchanged_not_read"] == 0


def test_without_the_flag_everything_is_read(home, capsys):
    run(capsys, home)
    main(["--no-community", "--json", str(home)])
    assert len(json.loads(capsys.readouterr().out)["files"]) == 3


def test_text_summary_mentions_it(home, capsys):
    main(["--no-community", "--no-color", "-q", "--skip-unchanged", str(home)])
    capsys.readouterr()
    main(["--no-community", "--no-color", "-q", "--skip-unchanged", str(home)])
    assert "2 unchanged since an earlier clean scan, not read again" in capsys.readouterr().out
