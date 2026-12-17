"""--processes: the programs running right now and the libraries (DLLs) they have loaded.

A file scan finds malware that is stored somewhere; this looks at what is actually running. Each
running program file and each loaded library is scanned like any other file, and the processes
themselves are checked for the usual disguises:

- Windows: a system program name (svchost.exe, lsass.exe, ...) running from the wrong folder, a
  name made to look like one (scvhost.exe, lsas.exe, svchost with a Cyrillic "с"), programs
  running from Temp, Downloads, the Recycle Bin, the top of AppData or ProgramData, or a folder
  inside Windows that any user can write to.
- Linux: a program running from memory only (memfd) or from a file deleted after it started,
  from /dev/shm or /tmp, and user programs pretending to be kernel threads ("[kworker/0:1]").

Read-only. Nothing is stopped, paused or changed, and no code is injected anywhere. Programs are
never asked for their memory: on Windows a process is only opened to read its own list of loaded
DLLs, and never the processes that hold sign-in secrets (lsass.exe and the other core Windows
processes) or security products, since that is what credential-stealing tools do. Full command
lines are not kept: they can hold passwords.
"""
from __future__ import annotations

import ntpath
import os
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from .analysis import Finding

DELETED = " (deleted)"      # what Linux appends to the path of a file removed while in use

# Windows system programs that malware likes to borrow the name of, with the folders under
# %SystemRoot% where the real ones live. The "Sys*" folders are 32-bit (SysWOW64) and Arm
# (SysArm32, SyChpe32) copies.
_SYS_DIRS = ("system32", "syswow64", "sysarm32", "sychpe32")
SYSTEM_PROGRAMS = {name: _SYS_DIRS for name in (
    "svchost", "lsass", "lsaiso", "csrss", "smss", "wininit", "winlogon", "services", "spoolsv",
    "taskhostw", "sihost", "dllhost", "conhost", "rundll32", "ctfmon", "runtimebroker", "dwm",
    "fontdrvhost", "searchindexer", "audiodg")}
SYSTEM_PROGRAMS["wmiprvse"] = tuple(d + "\\wbem" for d in _SYS_DIRS) + _SYS_DIRS
SYSTEM_PROGRAMS["explorer"] = ("",) + _SYS_DIRS        # C:\Windows\explorer.exe
# Long names: one letter added, dropped, changed or swapped is a disguise. Short ones only count
# with look-alike letters or a doubled letter, else ordinary names would match (Ssms.exe, SQL
# Server's tool, is one letter away from smss.exe).
_LONG_NAMES = ("svchost", "wininit", "winlogon", "spoolsv", "explorer", "taskhostw", "rundll32",
               "dllhost", "conhost", "fontdrvhost", "runtimebroker", "searchindexer")
_SHORT_NAMES = ("lsass", "csrss", "smss")
# Letters that look alike, mapped to one of them: digits and capitals that pass for letters, and
# the Cyrillic and Greek letters that look exactly like Latin ones.
_CONFUSABLE = str.maketrans({
    "1": "l", "i": "l", "|": "l", "0": "o", "5": "s", "4": "a", "3": "e",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "ѕ": "s", "і": "l", "ј": "j", "х": "x",
    "у": "y", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h", "ο": "o", "ν": "v", "α": "a",
    "ε": "e", "ι": "l", "κ": "k", "ρ": "p", "τ": "t", "χ": "x"})
# Core Windows processes and security products are never opened to list their DLLs.
_NEVER_OPEN = {"lsass.exe", "lsaiso.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe",
               "services.exe", "msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe", "mssense.exe",
               "securityhealthservice.exe", "mpcmdrun.exe", "sgrmbroker.exe"}
_SECURITY_FOLDERS = re.compile(
    r"\\(windows defender|windows defender advanced threat protection|microsoft security client|"
    r"avast software|avg|avira|bitdefender|carbon black|crowdstrike|cylance|cybereason|eset|f-secure|"
    r"kaspersky lab|malwarebytes|mcafee|norton|norton security|panda security|sentinelone|sophos|"
    r"symantec|trend micro|webroot)\\", re.I)
# Folders inside Windows that any user can write to (known ways around application whitelisting).
_WIN_WRITABLE = ("tasks", "tracing", "system32\\tasks", "system32\\spool\\drivers\\color",
                 "system32\\microsoft\\crypto\\rsa\\machinekeys", "system32\\com\\dmp",
                 "syswow64\\tasks", "syswow64\\com\\dmp", "registration\\crmlog")
# Linux kernel thread names a user program might borrow ("ps" shows them in brackets).
_KTHREAD = re.compile(r"(kworker|ksoftirqd|kthreadd|kswapd|kcompactd|khugepaged|kdevtmpfs|kauditd|"
                      r"khungtaskd|kblockd|ksmd|oom_reaper|writeback|migration|watchdog|cpuhp|rcu_|jbd2|irq/)")
_BRACKETED = re.compile(r"\[[\w./:+@-]+\]")
_PF_KTHREAD = 0x00200000    # /proc/PID/stat flag of kernel threads


@dataclass
class Proc:
    pid: int
    name: str                   # Windows: the program's file name; Linux: the process name (comm)
    exe: str = ""               # the program file, as the system reports it
    platform: str = ""          # "windows" or "linux": which checks apply
    modules: list = field(default_factory=list)       # libraries / DLLs it has loaded
    gone_modules: list = field(default_factory=list)  # Linux: (path, replaced) of libraries deleted since
    deleted: bool = False       # Linux: the program file was deleted after the program started
    replaced: bool = False      # ... and another file now has its name (usually a software update)
    memfd: bool = False         # Linux: runs from a memory-only file (memfd)
    disguise: str = ""          # Linux: the kernel-thread name it shows ("[kworker/0:1]"), if any
    root: str = ""              # Linux: /proc/PID/root when it sees other files than we do (a container)
    error: str = ""             # why its program file could not be found out
    modules_error: str = ""     # why its libraries could not be listed

    def __post_init__(self):
        if not self.platform:
            self.platform = "windows" if sys.platform == "win32" else "linux"

    # -------------------------------------------------------------------------- files to scan

    def exe_file(self) -> str:
        """The path to read the program from. A deleted, memory-only or container program can
        still be read through /proc/PID/exe while it runs."""
        if not self.exe:
            return ""
        if self.platform == "linux" and (self.deleted or self.memfd or self.root):
            return f"/proc/{self.pid}/exe"
        return self.exe

    def module_files(self) -> list:
        if self.platform == "windows":
            return list(self.modules)
        out = []
        for m in self.modules:
            if m.startswith(("/proc/", "/sys/")) or (m.startswith("/dev/") and not m.startswith("/dev/shm/")):
                continue
            out.append(self.root + m if self.root else m)
        return out

    # -------------------------------------------------------------------------- warning signs

    def findings(self, signed: bool = False, system_root: str | None = None) -> list:
        """What looks wrong about this process. `signed`: its program file has a valid signature,
        which makes a merely odd folder one level less worrying (a name disguise stays as it is)."""
        if self.platform == "windows":
            return self._windows(signed, system_root or windows_root())
        return self._linux()

    def _windows(self, signed: bool, system_root: str) -> list:
        out = []
        if not self.exe or _is_nt_path(self.exe):
            return out
        path = _strip_long_prefix(self.exe)
        name = ntpath.basename(path)
        stem, ext = ntpath.splitext(name.lower())
        folder = ntpath.normcase(ntpath.dirname(path))
        root = ntpath.normcase(system_root).rstrip("\\")
        homes = SYSTEM_PROGRAMS.get(stem)
        if homes is not None and ext != ".exe":
            out.append(Finding("process", "Windows system program name with the wrong file type", 4,
                               f"{name}: the real one is {stem}.exe"))
        elif homes is not None:
            if folder not in {(root + "\\" + d).rstrip("\\") for d in homes}:
                home = system_root.rstrip("\\") + ("" if homes[0] == "" else
                                                   "\\System32" + ("\\wbem" if homes[0].endswith("wbem") else ""))
                out.append(Finding("process", "Windows system program name, running from the wrong folder", 4,
                                   f"{name} belongs in {home}"))
        else:
            fake = _lookalike(stem)
            if fake and any(c > "\x7f" for c in stem):
                out.append(Finding("process", "Windows system program name written with look-alike letters", 4,
                                   f"{name} looks like {fake}.exe: " + _spell(stem)))
            elif fake and not any(folder == root + "\\" + d or folder.startswith(root + "\\" + d + "\\")
                                  for d in _SYS_DIRS):
                out.append(Finding("process", "Name made to look like a Windows system program", 3,
                                   f"{name} looks like {fake}.exe"))
        where = _windows_folder(path, root)
        if where:
            sev, label = where
            out.append(Finding("process", f"Runs from {label}", max(1, sev - 1) if signed else sev, path))
        for m in self.modules:
            w = _windows_folder(m, root)
            if w:
                out.append(Finding("process", f"Loaded a library (DLL) from {w[1]}", 2, m))
        return out

    def _linux(self) -> list:
        out = []
        if self.disguise:
            out.append(Finding("process", "Pretends to be a kernel thread", 4,
                               f"shows itself as {self.disguise} but runs {self.exe or 'a program file'}"))
        where = _linux_folder(self.exe) if self.exe and not self.memfd else None
        if self.memfd:
            if self.exe.startswith("/memfd:runc_cloned"):
                out.append(Finding("process", "Container runtime (runc) running from memory, as it does by design",
                                   1, self.exe))
            else:
                out.append(Finding("process", "Runs from memory only, with no program file on disk (memfd)", 3,
                                   self.exe))
        elif self.deleted and self.replaced:
            out.append(Finding("process", "Program file replaced since it started (usually a software update; "
                               "restart it to run the new version)", 1, self.exe))
        elif self.deleted:
            out.append(Finding("process", "Program file deleted while it runs", 3 if where else 2, self.exe))
        if where:
            out.append(Finding("process", f"Runs from {where[1]}", where[0], self.exe))
        for m in self.modules:
            w = _linux_folder(m)
            if w:
                out.append(Finding("process", f"Loaded a library from {w[1]}", 3 if w[0] >= 3 else 2, m))
        for m, replaced in self.gone_modules:
            if not replaced:
                w = _linux_folder(m)
                out.append(Finding("process", "Uses a library deleted after it was loaded", 3 if w else 2, m))
        return out


# ------------------------------------------------------------------------------ name checks

def _skeleton(s: str) -> str:
    return unicodedata.normalize("NFKC", s).lower().translate(_CONFUSABLE)


def _osa(a: str, b: str) -> int:
    """Edit distance counting a swap of two neighbouring letters as one edit."""
    d = [[i + j if i * j == 0 else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def _doubling(name: str) -> set:
    """`name` with one letter doubled, or one doubled letter written once."""
    out = {name[:i] + name[i] + name[i:] for i in range(len(name))}
    out |= {name[:i] + name[i + 1:] for i in range(len(name) - 1) if name[i] == name[i + 1]}
    return out - {name}


def _lookalike(stem: str) -> str:
    """The system program `stem` (lower case, no extension) is dressed up as, if any."""
    if stem in SYSTEM_PROGRAMS:
        return ""
    sk = _skeleton(stem)
    for target in SYSTEM_PROGRAMS:
        if sk == _skeleton(target) or re.fullmatch(re.escape(target) + r"(32|64|\d)", stem):
            return target
    for target in _LONG_NAMES:
        if abs(len(stem) - len(target)) <= 1 and _osa(sk, _skeleton(target)) == 1:
            return target
    for target in _SHORT_NAMES:
        variants = _doubling(target) - ({"sms"} if target == "smss" else set())
        if stem in variants or sk in {_skeleton(v) for v in variants}:
            return target
    return ""


def _spell(stem: str) -> str:
    """Which letters are not what they seem, e.g. 'с' (CYRILLIC SMALL LETTER ES)."""
    odd = [f"'{c}' ({unicodedata.name(c, hex(ord(c)))})" for c in stem if c > "\x7f"]
    return ", ".join(dict.fromkeys(odd)) or stem


# ------------------------------------------------------------------------------ folder checks

def windows_root() -> str:
    return os.environ.get("SystemRoot") or os.environ.get("windir") or "C:\\Windows"


def _strip_long_prefix(path: str) -> str:
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    return path[4:] if path.startswith(("\\\\?\\", "\\??\\")) else path


def _is_nt_path(path: str) -> bool:
    return path.lower().startswith("\\device\\")


def _windows_folder(path: str, root: str) -> tuple | None:
    """(severity, what kind of folder) for a program or DLL in a folder programs rarely run from."""
    p = ntpath.normcase(_strip_long_prefix(path))
    folder = ntpath.dirname(p)
    parts = folder.split("\\")
    for sub in _WIN_WRITABLE:
        w = root + "\\" + sub
        if folder == w or folder.startswith(w + "\\"):
            return 3, "a folder inside Windows that any user can write to"
    if "$recycle.bin" in parts:
        return 3, "the Recycle Bin"
    if re.fullmatch(r"[a-z]:\\users\\[^\\]+\\appdata\\(roaming|local|locallow)", folder):
        return 3, "the top of the AppData folder"
    if re.fullmatch(r"[a-z]:\\programdata", folder):
        return 3, "the top of the ProgramData folder"
    if "temp" in parts or "tmp" in parts:
        return 2, "a temporary folder"
    if "downloads" in parts:
        return 2, "the Downloads folder"
    if re.match(r"[a-z]:\\users\\public(\\|$)", folder):
        return 2, "the Public user folder"
    return None


def _linux_folder(path: str) -> tuple | None:
    if path.startswith("/dev/shm/"):
        return 3, "/dev/shm (a folder held in memory)"
    for tmp in ("/tmp/", "/var/tmp/"):
        if path.startswith(tmp):
            if any(part.startswith(".") for part in path[len(tmp):].split("/")):
                return 3, f"a hidden file or folder in {tmp[:-1]}"
            return 2, tmp[:-1]
    return None


# ------------------------------------------------------------------------------ collecting

class NotSupported(Exception):
    pass


def collect() -> list:
    """Every process this account can see. Read-only."""
    if sys.platform == "win32":
        return _windows_processes()
    if sys.platform.startswith("linux") and os.path.isdir("/proc/self"):
        return _linux_processes()
    raise NotSupported("--processes works on Windows and Linux; on this system it is not available yet")


def files_to_scan(procs: list) -> list:
    """Each running program file and loaded library once, as long as it can be read."""
    seen, out = set(), []
    for p in procs:
        for f in [p.exe_file()] + p.module_files():
            key = os.path.normcase(f)
            if f and key not in seen:
                seen.add(key)
                if os.path.isfile(f):
                    out.append(Path(f))
    return out


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _linux_processes(proc: str = "/proc") -> list:
    out = []
    try:
        my_root = os.stat(f"{proc}/self/root")
        my_root = (my_root.st_dev, my_root.st_ino)
    except OSError:
        my_root = None
    for entry in os.listdir(proc):
        if not entry.isdigit():
            continue
        pid, base = int(entry), f"{proc}/{entry}"
        try:
            stat = _read(base + "/stat")
            if int(stat[stat.rindex(b")") + 2:].split()[6]) & _PF_KTHREAD:
                continue            # a kernel thread: no program file
            name = os.fsdecode(_read(base + "/comm")).strip()
        except (OSError, ValueError, IndexError):
            continue                # ended while we looked
        try:
            link = os.readlink(base + "/exe")
        except FileNotFoundError:
            continue                # a zombie, or ended while we looked
        except OSError as e:
            out.append(Proc(pid, name, platform="linux",
                            error="access denied" if isinstance(e, PermissionError) else (e.strerror or str(e))))
            continue
        p = Proc(pid, name, platform="linux")
        try:
            r = os.stat(base + "/root")
            if my_root and (r.st_dev, r.st_ino) != my_root:
                p.root = base + "/root"
        except OSError:
            pass
        p.exe, p.deleted = _undelete(link, base + "/exe")
        p.memfd = p.exe.startswith("/memfd:")
        if p.deleted and not p.memfd:
            p.replaced = os.path.lexists(p.root + p.exe)
        try:
            argv = _read(base + "/cmdline")
        except OSError:
            argv = b"-"
        argv0 = os.fsdecode(argv.split(b"\0", 1)[0])
        if _BRACKETED.fullmatch(argv0):
            p.disguise = argv0      # only a bracketed name is kept: command lines can hold passwords
        elif not argv and _KTHREAD.match(name):
            p.disguise = f"[{name}]"
        try:
            mods = _maps(base + "/maps")
        except OSError as e:
            p.modules_error = "access denied" if isinstance(e, PermissionError) else (e.strerror or str(e))
            mods = []
        for m in mods:
            path, gone = _undelete(m, "")
            if path == p.exe or path.startswith(("/memfd:", "/SYSV", "[")):
                continue
            if gone:
                if all(path != g for g, _ in p.gone_modules):
                    p.gone_modules.append((path, os.path.lexists(p.root + path)))
            elif path not in p.modules:
                p.modules.append(path)
        out.append(p)
    return out


def _undelete(link: str, proc_link: str) -> tuple:
    """(path, deleted) from a /proc link that may end in ' (deleted)'. A file that really is
    named '... (deleted)' is told apart by comparing it with the open one."""
    if not link.endswith(DELETED):
        return link, False
    if proc_link:
        try:
            a, b = os.stat(link), os.stat(proc_link)
            if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino):
                return link, False
        except OSError:
            pass
    return link[:-len(DELETED)], True


def _maps(path: str) -> list:
    """Files mapped with execute permission: the program and its libraries."""
    out = []
    with open(path, "rb") as fh:
        for line in fh:
            parts = line.rstrip(b"\n").split(None, 5)
            if len(parts) == 6 and b"x" in parts[1] and parts[5][:1] == b"/":
                p = os.fsdecode(parts[5])
                if p not in out:
                    out.append(p)
    return out


# ------------------------------------------------------------------------------ Windows

_API = None


def _api():
    """kernel32 and ntdll with the calls used here declared (an own copy, so the declarations
    cannot clash with other code using ctypes.windll)."""
    global _API
    if _API is None:
        import ctypes
        from ctypes import wintypes

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                        ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

        class UNICODE_STRING(ctypes.Structure):
            _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                        ("Buffer", ctypes.c_void_p)]

        class SYSTEM_PROCESS_ID_INFORMATION(ctypes.Structure):
            _fields_ = [("ProcessId", ctypes.c_void_p), ("ImageName", UNICODE_STRING)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ntdll = ctypes.WinDLL("ntdll")

        def fn(dll, name, restype, *argtypes):
            f = getattr(dll, name)
            f.restype, f.argtypes = restype, list(argtypes)

        H, D, PD = wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
        fn(k32, "CreateToolhelp32Snapshot", H, D, D)
        fn(k32, "Process32FirstW", wintypes.BOOL, H, ctypes.POINTER(PROCESSENTRY32W))
        fn(k32, "Process32NextW", wintypes.BOOL, H, ctypes.POINTER(PROCESSENTRY32W))
        fn(k32, "OpenProcess", H, D, wintypes.BOOL, D)
        fn(k32, "CloseHandle", wintypes.BOOL, H)
        fn(k32, "QueryFullProcessImageNameW", wintypes.BOOL, H, D, wintypes.LPWSTR, PD)
        fn(k32, "QueryDosDeviceW", D, wintypes.LPCWSTR, wintypes.LPWSTR, D)
        fn(k32, "K32EnumProcessModulesEx", wintypes.BOOL, H, ctypes.POINTER(wintypes.HMODULE), D, PD, D)
        fn(k32, "K32GetModuleFileNameExW", D, H, wintypes.HMODULE, wintypes.LPWSTR, D)
        fn(ntdll, "NtQuerySystemInformation", ctypes.c_long, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
           ctypes.POINTER(wintypes.ULONG))
        _API = (ctypes, wintypes, k32, ntdll, PROCESSENTRY32W, SYSTEM_PROCESS_ID_INFORMATION)
    return _API


def _windows_processes() -> list:
    ctypes, wintypes, k32, _, PROCESSENTRY32W, _ = _api()
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)         # TH32CS_SNAPPROCESS
    if snap in (None, ctypes.c_void_p(-1).value):
        raise OSError(ctypes.get_last_error(), "could not list the running processes")
    found = []
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            found.append((e.th32ProcessID, e.szExeFile))
            ok = k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)

    devices = _device_map()
    root = windows_root()
    out = []
    for pid, name in found:
        if pid in (0, 4):
            continue                # the idle process and the kernel ("System"): no program file
        path = _image_path(pid) or _dos_path(_nt_image_path(pid), devices, root)
        if "\\" not in path:
            if name.lower() in ("registry", "memory compression", "secure system", "system") or \
                    name.lower().startswith("vmmem"):
                continue            # made by the kernel, without a program file
            out.append(Proc(pid, name, platform="windows", error="could not read its program path"))
            continue
        p = Proc(pid, name or ntpath.basename(path), _strip_long_prefix(path), platform="windows")
        if _is_nt_path(p.exe):
            p.error = "its program path is not on a drive letter"
        elif ntpath.basename(p.exe).lower() in _NEVER_OPEN or _SECURITY_FOLDERS.search(p.exe):
            p.modules_error = "not opened: a core Windows process or a security product"
        else:
            p.modules, p.modules_error = _windows_modules(pid, p.exe)
        out.append(p)
    return out


def _image_path(pid: int) -> str:
    ctypes, wintypes, k32, *_ = _api()
    h = k32.OpenProcess(0x1000, False, pid)             # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(32768)
        return buf.value if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)) else ""
    finally:
        k32.CloseHandle(h)


def _nt_image_path(pid: int) -> str:
    """The program path from the kernel's own process list (SystemProcessIdInformation), which
    needs no access to the process itself, so it also works for other users' and protected
    processes. It comes as a device path (\\Device\\HarddiskVolume3\\...)."""
    ctypes, _, _, ntdll, _, SYSTEM_PROCESS_ID_INFORMATION = _api()
    buf = ctypes.create_unicode_buffer(32767)
    info = SYSTEM_PROCESS_ID_INFORMATION()
    info.ProcessId = pid
    info.ImageName.MaximumLength = 65534
    info.ImageName.Buffer = ctypes.cast(buf, ctypes.c_void_p).value
    if ntdll.NtQuerySystemInformation(88, ctypes.byref(info), ctypes.sizeof(info), None) != 0:
        return ""
    return ctypes.wstring_at(info.ImageName.Buffer, info.ImageName.Length // 2)


def _device_map() -> dict:
    """\\Device\\HarddiskVolume3 -> C: for every drive letter."""
    ctypes, _, k32, *_ = _api()
    out = {}
    buf = ctypes.create_unicode_buffer(4096)
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if k32.QueryDosDeviceW(letter + ":", buf, 4096):
            out[buf.value.lower()] = letter + ":"
    return out


def _dos_path(nt: str, devices: dict, root: str = "C:\\Windows") -> str:
    low = nt.lower()
    for device, drive in devices.items():
        if low.startswith(device + "\\"):
            return drive + nt[len(device):]
    if low.startswith("\\device\\mup\\"):
        return "\\\\" + nt[len("\\device\\mup\\"):]
    if low.startswith("\\systemroot\\"):
        return root.rstrip("\\") + nt[len("\\systemroot"):]
    return _strip_long_prefix(nt)


def _windows_modules(pid: int, exe: str) -> tuple:
    """The DLLs a process has loaded, from Windows' list of its modules (PSAPI). Only that list
    is read, never the program's memory."""
    ctypes, wintypes, k32, *_ = _api()
    h = k32.OpenProcess(0x0400 | 0x0010, False, pid)    # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    if not h:
        err = ctypes.get_last_error()
        return [], "access denied" if err == 5 else f"could not open it (error {err})"
    try:
        n = 512
        while True:
            mods = (wintypes.HMODULE * n)()
            needed = wintypes.DWORD()
            if not k32.K32EnumProcessModulesEx(h, mods, ctypes.sizeof(mods), ctypes.byref(needed), 3):
                return [], f"could not list its DLLs (error {ctypes.get_last_error()})"
            count = needed.value // ctypes.sizeof(wintypes.HMODULE)
            if count <= n:
                break
            n = count + 64
        buf = ctypes.create_unicode_buffer(32768)
        out, me = [], ntpath.normcase(exe)
        for i in range(count):
            if mods[i] and k32.K32GetModuleFileNameExW(h, mods[i], buf, 32768):
                path = _strip_long_prefix(buf.value)
                if ntpath.normcase(path) != me and path not in out:
                    out.append(path)
        return out, ""
    finally:
        k32.CloseHandle(h)
