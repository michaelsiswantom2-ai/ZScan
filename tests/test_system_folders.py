"""Linux kernel views (/proc, /sys, /dev) are left out of folder walks, and no file can stall a scan."""
import os
import threading

import pytest

from zscan import scanner as scanner_mod
from zscan.cli import main
from zscan.scanner import Scanner, pseudo_mounts, read_regular_file
from zscan.yara_engine import YaraEngine

posix_only = pytest.mark.skipif(os.name == "nt", reason="FIFOs and /proc are POSIX")


def test_pseudo_mounts_reads_types_and_escaped_names(tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text("proc /proc proc rw 0 0\n"
                      "sysfs /sys sysfs rw 0 0\n"
                      "/dev/sda1 / ext4 rw 0 0\n"
                      "tmpfs /run tmpfs rw 0 0\n"
                      "proc /srv/odd\\040name proc rw 0 0\n"
                      "garbage\n")
    assert pseudo_mounts(str(mounts)) == {"/proc", "/sys", "/srv/odd name"}
    assert pseudo_mounts(str(tmp_path / "missing")) == set()


def test_walk_skips_system_folders_but_scans_one_named_directly(tmp_path, monkeypatch, capsys):
    root = tmp_path / "root"
    (root / "kernel").mkdir(parents=True)
    (root / "kernel" / "kmsg").write_text("would block forever on a real system")
    (root / "data").mkdir()
    (root / "data" / "a.txt").write_text("hello")
    monkeypatch.setattr(scanner_mod, "pseudo_mounts", lambda: {str(root / "kernel")})
    s = Scanner(YaraEngine(community=False))
    assert [p.name for p in s.iter_paths(root)] == ["a.txt"]
    assert s.system_folders == [str(root / "kernel")]
    # Asking for the folder itself still scans it.
    assert [p.name for p in Scanner(YaraEngine(community=False)).iter_paths(root / "kernel")] == ["kmsg"]
    assert main(["--no-community", "--no-color", str(root)]) == 0
    out = capsys.readouterr().out
    assert "Linux system folders" in out and str(root / "kernel") in out


@posix_only
def test_fifo_and_devices_do_not_stall_a_scan(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    s = Scanner(YaraEngine(community=False))
    result = {}
    t = threading.Thread(target=lambda: result.update(rep=s.scan_file(fifo)), daemon=True)
    t.start()
    t.join(10)
    assert not t.is_alive(), "reading a FIFO blocked the scan"
    assert result["rep"].verdict == "error" and "not a regular file" in result["rep"].error
    if os.path.exists("/dev/zero"):
        assert "not a regular file" in s.scan_file(__import__("pathlib").Path("/dev/zero")).error


@posix_only
def test_read_regular_file_caps_size(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"x" * 100)
    assert read_regular_file(p, 100) == b"x" * 100
    with pytest.raises(OSError):
        read_regular_file(p, 99)
