"""--processes: running programs and their libraries are listed, disguises flagged, their files
scanned. Read-only. The live tests start harmless copies of `sleep` (Linux) or `ping` (Windows)
and stop them again."""
import json
import ntpath
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from zscan import processes
from zscan.cli import main
from zscan.processes import Proc
from zscan.scanner import Scanner
from zscan.yara_engine import YaraEngine

from samples import EICAR

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads Linux /proc")
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="reads this Windows machine's processes")


def win(path, signed=False, modules=()):
    p = Proc(1, ntpath.basename(path), path, platform="windows", modules=list(modules))
    return [(f.severity, f.title) for f in p.findings(signed=signed, system_root="C:\\Windows")]


@pytest.mark.parametrize("path", [
    r"C:\Windows\System32\svchost.exe", r"C:\WINDOWS\system32\SVCHOST.EXE", r"C:\Windows\SysWOW64\rundll32.exe",
    r"C:\Windows\explorer.exe", r"C:\Windows\System32\wbem\WmiPrvSE.exe", r"C:\Windows\System32\taskhost.exe",
    r"C:\Windows\System32\dllhst3g.exe", r"\\?\C:\Windows\System32\lsass.exe",
    r"C:\Program Files\Microsoft SQL Server Management Studio 19\Common7\IDE\Ssms.exe",
    r"C:\Program Files\Explorer++\Explorer++.exe", r"C:\Users\bob\AppData\Roaming\Zoom\bin\Zoom.exe",
    r"C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe", r"C:\Tools\service.exe",
    r"C:\Tools\iexplore.exe", r"C:\Tools\sms.exe"])
def test_ordinary_windows_programs_are_quiet(path):
    assert win(path) == []


WRONG_FOLDER = "Windows system program name, running from the wrong folder"
LOOKALIKE = "Name made to look like a Windows system program"


@pytest.mark.parametrize("path, expected", [
    (r"C:\Users\bob\AppData\Roaming\svchost.exe", (4, WRONG_FOLDER)),
    (r"C:\Program Files\Foo\lsass.exe", (4, WRONG_FOLDER)),
    (r"C:\Users\bob\Desktop\explorer.exe", (4, WRONG_FOLDER)),
    (r"C:\Windows\Temp\conhost.exe", (4, WRONG_FOLDER)),
    (r"C:\Windows\explorer.scr", (4, "Windows system program name with the wrong file type")),
    ("C:\\Users\\bob\\sv\u0441host.exe", (4, "Windows system program name written with look-alike letters")),
    (r"C:\Users\bob\AppData\Local\Temp\scvhost.exe", (3, LOOKALIKE)),
    (r"C:\Windows\svchosts.exe", (3, LOOKALIKE)),
    (r"C:\Users\bob\System32\svch0st.exe", (3, LOOKALIKE)),       # a folder that is merely called System32
    (r"C:\ProgramData\lsas.exe", (3, LOOKALIKE)),
    (r"C:\Tools\csrsss.exe", (3, LOOKALIKE)),
    (r"C:\Tools\rundI32.exe", (3, LOOKALIKE)),
    (r"C:\Tools\lsass2.exe", (3, LOOKALIKE)),
    (r"C:\Tools\winlogin.exe", (3, LOOKALIKE)),
    (r"C:\Users\bob\AppData\Roaming\upd.exe", (3, "Runs from the top of the AppData folder")),
    (r"C:\ProgramData\upd.exe", (3, "Runs from the top of the ProgramData folder")),
    (r"C:\Windows\Tasks\x.exe", (3, "Runs from a folder inside Windows that any user can write to")),
    (r"C:\Windows\System32\spool\drivers\color\x.exe",
     (3, "Runs from a folder inside Windows that any user can write to")),
    (r"C:\$Recycle.Bin\S-1-5-21-1\a.exe", (3, "Runs from the Recycle Bin")),
    (r"C:\Users\bob\Downloads\setup.exe", (2, "Runs from the Downloads folder")),
    (r"C:\Users\bob\AppData\Local\Temp\is-AB12.tmp\setup.tmp", (2, "Runs from a temporary folder")),
    (r"C:\Users\Public\Music\a.exe", (2, "Runs from the Public user folder")),
])
def test_windows_disguises_and_odd_folders(path, expected):
    assert expected in win(path)


def test_a_valid_signature_softens_an_odd_folder_but_not_a_disguise():
    assert win(r"C:\Users\bob\Downloads\setup.exe", signed=True) == [(1, "Runs from the Downloads folder")]
    assert win(r"C:\Users\bob\AppData\Roaming\upd.exe", signed=True) == [(2, "Runs from the top of the AppData folder")]
    assert (4, WRONG_FOLDER) in win(r"C:\Users\bob\Downloads\svchost.exe", signed=True)


def test_windows_dll_loaded_from_temp():
    mods = [r"C:\Users\bob\AppData\Local\Temp\x\hook.dll", r"C:\Windows\System32\ntdll.dll"]
    assert win(r"C:\Program Files\App\app.exe", modules=mods) == [(2, "Loaded a library (DLL) from a temporary folder")]


def test_kernel_device_paths_become_drive_paths():
    devices = {"\\device\\harddiskvolume3": "C:", "\\device\\harddiskvolume1": "D:"}
    dos = processes._dos_path
    assert dos(r"\Device\HarddiskVolume3\Windows\System32\svchost.exe", devices) == r"C:\Windows\System32\svchost.exe"
    assert dos(r"\Device\HarddiskVolume10\x.exe", devices) == r"\Device\HarddiskVolume10\x.exe"   # not volume 1
    assert dos(r"\Device\Mup\server\share\a.exe", devices) == r"\\server\share\a.exe"
    assert dos(r"\SystemRoot\System32\smss.exe", devices, "C:\\Windows") == r"C:\Windows\System32\smss.exe"
    assert dos(r"\??\C:\Windows\x.exe", devices) == r"C:\Windows\x.exe"
    # A path on no drive letter (a container's disk) gets no folder checks rather than a wrong alarm.
    container = Proc(1, "svchost.exe", r"\Device\VhdHardDisk{1}\Windows\System32\svchost.exe", platform="windows")
    assert container.findings(system_root="C:\\Windows") == []


def lin(**kw):
    return [(f.severity, f.title) for f in Proc(1, "x", platform="linux", **kw).findings()]


def test_linux_warning_signs():
    assert lin(exe="/usr/bin/python3") == []
    assert lin(exe="/tmp/build/a.out") == [(2, "Runs from /tmp")]
    assert lin(exe="/tmp/.x/miner") == [(3, "Runs from a hidden file or folder in /tmp")]
    assert lin(exe="/var/tmp/.cache") == [(3, "Runs from a hidden file or folder in /var/tmp")]
    assert lin(exe="/dev/shm/x") == [(3, "Runs from /dev/shm (a folder held in memory)")]
    assert lin(exe="/memfd:payload", memfd=True, deleted=True) == [
        (3, "Runs from memory only, with no program file on disk (memfd)")]
    assert lin(exe="/memfd:runc_cloned:/proc/self/exe", memfd=True, deleted=True)[0][0] == 1
    assert [s for s, _ in lin(exe="/usr/sbin/sshd", deleted=True, replaced=True)] == [1]   # updated since
    assert lin(exe="/home/u/bin/tool", deleted=True) == [(2, "Program file deleted while it runs")]
    assert (3, "Program file deleted while it runs") in lin(exe="/tmp/x", deleted=True)
    assert lin(exe="/usr/bin/sleep", disguise="[kworker/0:1]") == [(4, "Pretends to be a kernel thread")]
    assert lin(exe="/usr/bin/app", modules=["/dev/shm/libx.so", "/usr/lib/libc.so.6"]) == [
        (3, "Loaded a library from /dev/shm (a folder held in memory)")]
    assert lin(exe="/usr/bin/app", modules=["/tmp/libx.so"]) == [(2, "Loaded a library from /tmp")]
    assert lin(exe="/usr/bin/app", gone_modules=[("/usr/lib/libssl.so.3", True)]) == []
    assert lin(exe="/usr/bin/app", gone_modules=[("/opt/x/libx.so", False)]) == [
        (2, "Uses a library deleted after it was loaded")]


def _fake_proc(tmp_path):
    """A small /proc: init, a kernel thread, a zombie, a disguised miner, a container program and a
    program that clears its command line and borrows a kernel thread's name."""
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    os.symlink("/", proc / "self" / "root")
    (tmp_path / "container").mkdir()
    lib = "7f00-7f10 r-xp 0000 08:01 42                         "

    def add(pid, comm, exe=None, flags=0x400100, cmdline=b"x\0", maps="", root="/"):
        d = proc / str(pid)
        d.mkdir()
        (d / "stat").write_bytes(f"{pid} ({comm}) S 1 1 1 0 -1 {flags} 0 0 0".encode())
        (d / "comm").write_text(comm + "\n")
        (d / "cmdline").write_bytes(cmdline)
        (d / "maps").write_text(maps)
        os.symlink(root, d / "root")
        if exe:
            os.symlink(exe, d / "exe")

    add(1, "init", "/sbin/init", cmdline=b"/sbin/init\0splash\0", maps=lib + "/usr/lib/libc.so.6\n")
    add(2, "kthreadd", flags=0x208040, cmdline=b"")
    add(3, "defunct")
    add(4, "miner", "/tmp/.hidden/miner (deleted)", cmdline=b"[kworker/0:2]\0",
        maps=(lib + "/tmp/.hidden/miner (deleted)\n" + lib + "/usr/lib/libc.so.6\n" + lib + "/dev/shm/libz.so\n"
              + lib + "/opt/gone/libold.so (deleted)\n"
              + "7f10-7f20 r--p 0000 08:01 43                         /usr/lib/data.bin\n"
              + "7f20-7f30 r-xp 0000 00:00 0                          [vdso]\n"))
    add(5, "nginx", "/usr/sbin/nginx", cmdline=b"nginx: worker process\0", root=str(tmp_path / "container"),
        maps=lib + "/usr/lib/libssl.so.3\n")
    add(6, "kworker/1:1", "/usr/local/bin/x", cmdline=b"")
    return proc


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links like Linux's /proc")
def test_reading_a_proc_folder(tmp_path):
    procs = {p.pid: p for p in processes._linux_processes(str(_fake_proc(tmp_path)))}
    assert sorted(procs) == [1, 4, 5, 6]            # no kernel thread, no zombie
    assert procs[1].exe == "/sbin/init" and procs[1].modules == ["/usr/lib/libc.so.6"]
    assert procs[1].findings() == [] and procs[1].disguise == ""        # its command line is not kept
    miner = procs[4]
    assert miner.exe == "/tmp/.hidden/miner" and miner.deleted and not miner.replaced
    assert miner.disguise == "[kworker/0:2]" and miner.modules == ["/usr/lib/libc.so.6", "/dev/shm/libz.so"]
    assert miner.gone_modules == [("/opt/gone/libold.so", False)]
    assert miner.exe_file() == "/proc/4/exe"            # read through /proc while it runs
    titles = {f.title: f.severity for f in miner.findings()}
    assert titles["Pretends to be a kernel thread"] == 4
    assert titles["Program file deleted while it runs"] == 3
    assert titles["Loaded a library from /dev/shm (a folder held in memory)"] == 3
    nginx = procs[5]
    assert nginx.root.endswith("/5/root") and nginx.exe_file() == "/proc/5/exe"     # a container's own files
    assert nginx.module_files() == [nginx.root + "/usr/lib/libssl.so.3"]
    assert procs[6].disguise == "[kworker/1:1]"


def _wait_for(pid, predicate, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if predicate(os.readlink(f"/proc/{pid}/exe")):
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError(f"process {pid} did not start in time")


# The shell runs these as a stand-in program; it stays while its sleep runs ("; :" stops it from
# handing over to sleep). Not sleep itself: Rust coreutils refuses to run under another name.
SHELL = os.path.realpath(shutil.which("sh") or "/bin/sh")
WAIT = ["sh", "-c", "sleep 60; :"]


def _stop(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        proc.kill()
    proc.wait()


@linux_only
def test_live_own_process_and_libraries():
    me = {p.pid: p for p in processes.collect()}[os.getpid()]
    assert os.path.samefile(me.exe, sys.executable)
    assert any(re.match(r"(libc[.-]|ld-linux|ld-musl|libpython)", os.path.basename(m)) for m in me.modules)
    assert not me.error and not me.deleted and not me.memfd


@linux_only
def test_live_deleted_program_is_still_scanned(tmp_path):
    copy = tmp_path / "sleepy"
    shutil.copy2(SHELL, copy)
    proc = subprocess.Popen(WAIT, executable=str(copy), start_new_session=True)
    try:
        _wait_for(proc.pid, lambda link: link.startswith(str(copy)))
        copy.unlink()
        p = {p.pid: p for p in processes.collect()}[proc.pid]
        assert p.deleted and not p.replaced and p.exe == str(copy)
        assert any(f.title == "Program file deleted while it runs" for f in p.findings())
        assert Path(f"/proc/{proc.pid}/exe") in processes.files_to_scan([p])
        rep = Scanner(YaraEngine(community=False)).scan_file(Path(f"/proc/{proc.pid}/exe"))
        assert rep.file_type == "elf" and not rep.error
    finally:
        _stop(proc)


@linux_only
def test_live_program_running_from_memory_only():
    fd = os.memfd_create("zscan-test", 0)
    try:
        with open(SHELL, "rb") as fh:
            os.write(fd, fh.read())
        try:
            proc = subprocess.Popen(WAIT, executable=f"/proc/{os.getpid()}/fd/{fd}", start_new_session=True)
        except OSError as e:
            pytest.skip(f"this system does not run programs from memory: {e}")
    finally:
        os.close(fd)
    try:
        _wait_for(proc.pid, lambda link: link.startswith("/memfd:zscan-test"))
        p = {p.pid: p for p in processes.collect()}[proc.pid]
        assert p.memfd and p.exe_file() == f"/proc/{proc.pid}/exe"
        assert [(f.severity, f.title) for f in p.findings()] == [
            (3, "Runs from memory only, with no program file on disk (memfd)")]
        assert Path(f"/proc/{proc.pid}/exe") in processes.files_to_scan([p])
    finally:
        _stop(proc)


@linux_only
def test_live_fake_kernel_thread():
    proc = subprocess.Popen(["[kworker/u8:2]"] + WAIT[1:], executable=SHELL, start_new_session=True)
    try:
        _wait_for(proc.pid, lambda link: link == SHELL)
        deadline = time.monotonic() + 15
        while True:
            p = {p.pid: p for p in processes.collect()}[proc.pid]
            if p.disguise or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        assert p.disguise == "[kworker/u8:2]"
        assert (4, "Pretends to be a kernel thread") in [(f.severity, f.title) for f in p.findings()]
    finally:
        _stop(proc)


@windows_only
def test_live_windows_own_process_and_dlls():
    me = {p.pid: p for p in processes.collect()}[os.getpid()]
    assert re.fullmatch(r"pythonw?(3(\.\d+)?)?(_d)?\.exe", ntpath.basename(me.exe), re.I), me.exe
    assert any(re.search(r"\\python3\d*\.dll$", m, re.I) for m in me.modules), me.modules[:20]
    assert any(m.lower().endswith("\\ntdll.dll") for m in me.modules)
    assert not me.error and not me.modules_error


@windows_only
def test_live_windows_program_running_from_temp(tmp_path):
    # A copy of cmd.exe, as a program from a Temp folder; it waits on ping, which it starts.
    copy = tmp_path / "waiter.exe"
    shutil.copy2(Path(processes.windows_root()) / "System32" / "cmd.exe", copy)
    proc = subprocess.Popen([str(copy), "/c", "ping -n 60 127.0.0.1 >nul"], stdout=subprocess.DEVNULL)
    try:
        p = None
        deadline = time.monotonic() + 15
        while p is None or not p.exe:
            assert time.monotonic() < deadline and proc.poll() is None, "the copy did not start"
            p = {p.pid: p for p in processes.collect()}.get(proc.pid)
            time.sleep(0.1)
        assert os.path.samefile(p.exe, copy)
        assert (2, "Runs from a temporary folder") in [(f.severity, f.title) for f in p.findings()]
        assert Path(p.exe) in processes.files_to_scan([p])
    finally:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
        proc.wait()


@windows_only
def test_live_windows_kernel_list_matches_the_usual_path():
    nt = processes._nt_image_path(os.getpid())
    assert nt.lower().startswith("\\device\\"), nt
    assert os.path.samefile(processes._dos_path(nt, processes._device_map()), processes._image_path(os.getpid()))


def _fake_collect(tmp_path, monkeypatch):
    bad = tmp_path / "upd.exe"
    bad.write_bytes(EICAR)              # stands in for a malicious running program
    ok = tmp_path / "ok.exe"
    ok.write_bytes(b"just a harmless file\n")
    procs = [Proc(4242, "upd.exe", str(bad)), Proc(4343, "ok.exe", str(ok)), Proc(4444, "locked", error="access denied")]
    monkeypatch.setattr(processes, "collect", lambda: procs)
    return bad


def test_cli_scans_running_programs(tmp_path, monkeypatch, capsys):
    bad = _fake_collect(tmp_path, monkeypatch)
    assert main(["--no-community", "--no-color", "-q", "--processes"]) == 2
    out = capsys.readouterr().out
    assert "Running now: 3 processes; 2 program files and 0 libraries scanned above; 1 could not be read" in out
    assert f"program found MALICIOUS: {bad}" in out
    main(["--no-community", "--json", "--processes"])
    doc = json.loads(capsys.readouterr().out)
    by_pid = {p["pid"]: p for p in doc["processes"]}
    assert by_pid[4242]["flagged_files"] == [{"kind": "program", "path": str(bad), "verdict": "malicious"}]
    assert by_pid[4343]["flagged_files"] == [] and by_pid[4444]["error"] == "access denied"
    main(["--no-community", "--format", "html", "--processes"])
    page = capsys.readouterr().out
    assert "Running programs with warning signs (" in page and "zscan report: running programs" in page
    assert f"program found MALICIOUS: {bad}" in page


def test_cli_program_that_ended_before_its_scan_is_no_error(tmp_path, monkeypatch, capsys):
    gone = tmp_path / "gone.exe"
    monkeypatch.setattr(processes, "collect", lambda: [Proc(4242, "gone.exe", str(gone))])
    monkeypatch.setattr(processes, "files_to_scan", lambda procs: [gone])
    assert main(["--no-community", "--no-color", "--processes"]) == 0
    assert "does not exist" not in capsys.readouterr().err


def test_cli_processes_conflicts(tmp_path):
    with pytest.raises(SystemExit):
        main(["--processes", "--watch", str(tmp_path)])
    with pytest.raises(SystemExit):
        main(["--keys", "--processes"])
