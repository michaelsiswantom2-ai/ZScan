"""--autoruns: what starts by itself on this computer, and the files behind it.

Malware that wants to survive a restart has to register somewhere: a Run key, the Startup
folder, a scheduled task or a service on Windows; cron, a systemd unit, an autostart entry or a
shell profile on Linux; a launch agent or daemon on a Mac. This lists those entries (read-only:
nothing is changed or disabled), scans the programs and scripts they start like any other file,
and flags command lines with the usual first-stage shapes (PowerShell with hidden or encoded
commands, script hosts, downloads, programs in Temp or AppData).
"""
from __future__ import annotations

import glob
import ntpath
import os
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path

from . import xmltags
from .analysis import Finding, string_findings
from .lnk import RISKY_ARGS, _INTERP


@dataclass
class Entry:
    where: str          # e.g. "HKCU\\...\\Run: OneDrive", "/etc/cron.d/php"
    command: str        # the command line as registered
    program: str = ""   # the file it starts, if it could be worked out and exists
    source: str = ""    # the file that defines the entry (crontab, unit, task XML), if any
    unusual: str = ""   # why the entry itself is a warning sign (a value Windows rarely has changed)
    loaded: bool = False  # a file loaded where it is (profile, Office start-up file), not a command line

    def findings(self) -> list:
        out = []
        cmd = self.command
        if self.source.endswith("ld.so.preload"):
            try:
                if os.path.getsize(self.source) > 0:
                    out.append(Finding("autorun", "Libraries forced into every program (/etc/ld.so.preload)", 3,
                                       "a classic Linux rootkit trick; rarely set on purpose"))
            except OSError:
                pass
            return out
        if self.where.startswith("Service") and re.search(
                r"\\(temp|appdata|users\\public|programdata\\[^\\]+\.(exe|sys|dll))\b|\\downloads\\", cmd, re.I):
            # Services and drivers run as SYSTEM or in the kernel; installers put them in
            # Program Files or System32, not in folders any user can write to.
            out.append(Finding("autorun", "Service or driver started from a folder any user can write to", 4,
                               cmd[:200]))
        if self.unusual:
            out.append(Finding("autorun", self.unusual, 3, cmd[:200]))
        interp = _INTERP.search(_first_word(cmd).replace('"', ""))
        if interp and RISKY_ARGS.search(cmd):
            out.append(Finding("autorun", f"Starts {interp.group(1).lower()} with a risky command line", 4,
                               cmd[:200]))
        elif not out and not self.loaded and RISKY_ARGS.search(cmd) and re.search(r"temp|appdata|\\users\\public|/tmp/|/dev/shm/", cmd, re.I):
            out.append(Finding("autorun", "Starts a program from a temporary or per-user folder", 3, cmd[:200]))
        out += [f for f in string_findings(cmd.encode("utf-8", "replace")) if f.severity >= 3]
        return out


def _first_word(cmd: str) -> str:
    cmd = cmd.strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    return cmd.split(" ", 1)[0] if cmd else ""


def program_of(cmd: str) -> str:
    """The existing file a command line starts: its first word, or, for an interpreter, the
    first argument that names a file (the script it runs)."""
    expanded = os.path.expandvars(cmd)
    first = _first_word(expanded)
    words = []
    try:
        words = shlex.split(expanded, posix=os.name != "nt")
    except ValueError:
        words = expanded.split()
    if _INTERP.search(first) or re.search(r"(^|/)(ba|z|da)?sh$|python[0-9.]*$|perl$|node$", first):
        candidates = words[1:] + [first]        # the script it runs matters more than the interpreter
    else:
        candidates = [first]
    for w in candidates:
        w = w.strip('"').rstrip(",;")
        if not w or w.startswith(("-", "/")) and os.name == "nt":
            continue
        if os.path.isfile(w):
            return w
        if os.name == "nt" and not os.path.splitext(w)[1] and os.path.isfile(w + ".exe"):
            return w + ".exe"
    return ""


# ---------------------------------------------------------------- Windows

RUN_KEYS = [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"]


def _windows() -> list:
    import winreg
    out = []
    for hive, label in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for key in RUN_KEYS:
            try:
                with winreg.OpenKey(hive, key) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        i += 1
                        if isinstance(value, str) and value.strip():
                            out.append(Entry(f"{label}\\{key}: {name}", value))
            except OSError:
                continue
    for folder in (os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
                   os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp")):
        for p in sorted(glob.glob(os.path.join(folder, "*"))):
            if os.path.isfile(p) and not p.lower().endswith("desktop.ini"):
                out.append(Entry(f"Startup folder: {os.path.basename(p)}", p, program=p))
    out += _services(winreg)
    out += _hijacks(winreg)
    out += _start_files(os.path.expandvars)
    out += _browser_extensions(browser_profiles(os.path.expanduser("~"), os.environ.get("LOCALAPPDATA", "")))
    tasks = os.path.expandvars(r"%SystemRoot%\System32\Tasks")
    for p in sorted(glob.glob(os.path.join(tasks, "**", "*"), recursive=True)):
        if os.path.isfile(p):
            out += _task_entries(p, tasks)
    return out


# Values that start something at every logon or program start and that Windows sets itself; a
# value other than the usual one (None: any value at all) is how malware hides there.
HIJACK_VALUES = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", r"explorer\.exe"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit",
     r"(c:\\windows\\system32\\)?userinit\.exe,?"),
    ("HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", None),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", None),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", None),
    ("HKCU", r"Software\Microsoft\Command Processor", "AutoRun", None),
    ("HKLM", r"SOFTWARE\Microsoft\Command Processor", "AutoRun", None),
    ("HKCU", "Environment", "UserInitMprLogonScript", None),
]
IFEO = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"


def _hijacks(winreg) -> list:
    """Winlogon, AppInit, Command Processor and logon-script values that differ from Windows'
    own, and Image File Execution Options debuggers (which start instead of the named program)."""
    out = []
    hives = {"HKCU": getattr(winreg, "HKEY_CURRENT_USER", None), "HKLM": winreg.HKEY_LOCAL_MACHINE}
    for label, key, name, usual in HIJACK_VALUES:
        try:
            with winreg.OpenKey(hives[label], key) as k:
                value = winreg.QueryValueEx(k, name)[0]
        except (OSError, TypeError):
            continue
        if not isinstance(value, str) or not value.strip() or usual and re.fullmatch(usual, value.strip(), re.I):
            continue
        out.append(Entry(f"{label}\\{key}: {name}", value.strip(),
                         unusual=f"{name} changed from Windows' own value (start-up hijack)"))
    try:
        ifeo = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, IFEO)
    except OSError:
        return out
    with ifeo:
        i = 0
        while True:
            try:
                program = winreg.EnumKey(ifeo, i)
            except OSError:
                break
            i += 1
            try:
                with winreg.OpenKey(ifeo, program) as k:
                    debugger = winreg.QueryValueEx(k, "Debugger")[0]
            except OSError:
                continue
            if isinstance(debugger, str) and debugger.strip():
                out.append(Entry(f"HKLM\\{IFEO}\\{program}: Debugger", debugger.strip(),
                                 unusual=f"Starts instead of {program} (Image File Execution Options debugger)"))
    return out


PROFILE_NAMES = ("profile.ps1", "Microsoft.PowerShell_profile.ps1")


def _start_files(expand) -> list:
    """Files that run or load at each start of PowerShell or Office: PowerShell profiles (Windows
    PowerShell and PowerShell 7, per user and for everyone) and Excel's and Word's start-up folders."""
    out = []
    folders = [expand(r"%USERPROFILE%\Documents\WindowsPowerShell"), expand(r"%USERPROFILE%\Documents\PowerShell"),
               expand(r"%SystemRoot%\System32\WindowsPowerShell\v1.0")]
    for folder in folders:
        for name in PROFILE_NAMES:
            p = os.path.join(folder, name)
            if "%" not in p and os.path.isfile(p):
                out.append(Entry(f"PowerShell profile: {p}", p, program=p, source=p, loaded=True))
    for label, folder in (("Excel start-up folder", r"%APPDATA%\Microsoft\Excel\XLSTART"),
                          ("Word start-up folder", r"%APPDATA%\Microsoft\Word\STARTUP")):
        folder = expand(folder)
        if "%" in folder:
            continue
        for p in sorted(glob.glob(os.path.join(folder, "*"))):
            if os.path.isfile(p):
                out.append(Entry(f"{label}: {os.path.basename(p)}", p, program=p, loaded=True))
    return out


# ---------------------------------------------------------------- browser extensions

STORE_UPDATE_URLS = ("https://clients2.google.com/service/update2/crx",
                     "https://edge.microsoft.com/extensionwebstorebase/", "https://extensionwebstorebase.edgesvc.net/")
# Permissions that let an extension read or steer everything the person does on the web.
POWERFUL = {"cookies", "webRequest", "webRequestBlocking", "declarativeNetRequestWithHostAccess", "debugger",
            "nativeMessaging", "scripting", "proxy", "clipboardRead", "history", "tabs", "management"}
ALL_SITES = ("<all_urls>", "*://*/*", "http://*/*", "https://*/*")


def browser_profiles(home: str, local_appdata: str = "") -> list:
    """(browser name, profile folder) for Chrome-family browsers on Linux, Mac and Windows."""
    mac = os.path.join(home, "Library", "Application Support")
    roots = [("Chrome", os.path.join(home, ".config", "google-chrome")),
             ("Chromium", os.path.join(home, ".config", "chromium")),
             ("Edge", os.path.join(home, ".config", "microsoft-edge")),
             ("Brave", os.path.join(home, ".config", "BraveSoftware", "Brave-Browser")),
             ("Chrome", os.path.join(mac, "Google", "Chrome")),
             ("Chromium", os.path.join(mac, "Chromium")),
             ("Edge", os.path.join(mac, "Microsoft Edge")),
             ("Brave", os.path.join(mac, "BraveSoftware", "Brave-Browser"))]
    if local_appdata:
        roots += [("Chrome", os.path.join(local_appdata, "Google", "Chrome", "User Data")),
                  ("Edge", os.path.join(local_appdata, "Microsoft", "Edge", "User Data")),
                  ("Brave", os.path.join(local_appdata, "BraveSoftware", "Brave-Browser", "User Data"))]
    out = []
    for name, root in roots:
        for profile in sorted(glob.glob(os.path.join(root, "Default")) + glob.glob(os.path.join(root, "Profile *"))):
            out.append((name, profile))
    return out


def _browser_extensions(profiles: list) -> list:
    """Installed extensions of each profile. One from outside the browsers' web stores that can
    read every site and use cookies, web requests, the debugger or a native helper is how
    infostealers and ad injectors sideload themselves, so it is MED; the others are only listed."""
    import json
    out = []
    for browser, profile in profiles:
        for manifest in sorted(glob.glob(os.path.join(profile, "Extensions", "*", "*", "manifest.json"))):
            try:
                with open(manifest, encoding="utf-8-sig") as fh:
                    doc = json.load(fh)
            except (OSError, ValueError):
                continue
            if not isinstance(doc, dict):
                continue
            ext_id = os.path.basename(os.path.dirname(os.path.dirname(manifest)))
            name = str(doc.get("name", ext_id))[:80]
            perms = [p for p in (doc.get("permissions") or []) + (doc.get("host_permissions") or [])
                     + (doc.get("optional_permissions") or []) if isinstance(p, str)]
            for cs in doc.get("content_scripts") or []:
                if isinstance(cs, dict):
                    perms += [m for m in cs.get("matches") or [] if isinstance(m, str)]
            store = str(doc.get("update_url", "")).startswith(STORE_UPDATE_URLS)
            broad = any(p in ALL_SITES for p in perms)
            powerful = sorted(set(perms) & POWERFUL)
            unusual = ""
            if not store and broad and powerful:
                unusual = (f"Browser extension from outside the web store can read every site "
                           f"({', '.join(powerful[:4])})")
            out.append(Entry(f"Browser extension ({browser}, {os.path.basename(profile)}): {name} [{ext_id}]",
                             manifest, source=manifest, unusual=unusual, loaded=True))
    return out


SERVICE_START = {0: "boot", 1: "system", 2: "automatic"}


def service_path(image: str) -> str:
    """A service's ImagePath as a normal path: drivers are often written as \\SystemRoot\\...,
    system32\\drivers\\... or \\??\\C:\\..."""
    root = os.environ.get("SystemRoot", r"C:\Windows")
    # %SystemRoot%-style variables (REG_EXPAND_SZ), expanded the Windows way on any platform.
    p = re.sub(r"%([^%\s]+)%", lambda m: os.environ.get(m.group(1), m.group(0)), image.strip())
    low = p.lower()
    if low.startswith("\\??\\"):
        p = p[4:]
    elif low.startswith("\\systemroot\\"):
        p = root + p[len("\\SystemRoot"):]
    elif low.startswith(("system32\\", "syswow64\\")):
        p = ntpath.join(root, p)
    return p


def _services(winreg) -> list:
    """Services and drivers that start with Windows (boot, system or automatic start)."""
    out = []
    base = r"SYSTEM\CurrentControlSet\Services"
    try:
        services = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return out
    with services:
        i = 0
        while True:
            try:
                name = winreg.EnumKey(services, i)
            except OSError:
                break
            i += 1
            try:
                with winreg.OpenKey(services, name) as k:
                    image = winreg.QueryValueEx(k, "ImagePath")[0]
                    start = winreg.QueryValueEx(k, "Start")[0]
            except OSError:
                continue
            if not isinstance(image, str) or start not in SERVICE_START:
                continue
            out.append(Entry(f"Service ({SERVICE_START[start]} start): {name}", service_path(image)))
    return out


def _task_entries(path: str, root: str) -> list:
    try:
        raw = open(path, "rb").read(1 << 20)
    except OSError:
        return []
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
    actions: list[dict] = []
    for tag, _, inner in xmltags.walk(text, "Exec|Command|Arguments"):
        if tag == "exec":
            actions.append({})
        elif actions and not tag.startswith("/"):
            actions[-1][tag] = inner.strip()
    out = []
    for action in actions:
        cmd, args = action.get("command", ""), action.get("arguments", "")
        if cmd:
            line = f'"{cmd}" {args}'.strip() if " " in cmd else f"{cmd} {args}".strip()
            out.append(Entry(f"Scheduled task: {os.path.relpath(path, root)}", line, source=path))
    return out


# ---------------------------------------------------------------- Linux

def _cron_lines(path: str, system: bool) -> list:
    out = []
    try:
        text = open(path, encoding="utf-8", errors="replace").read(1 << 20)
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue
        parts = line.split(None, 6 if system else 5)
        if line.startswith("@"):
            parts = line.split(None, 2 if system else 1)
            cmd = parts[-1] if len(parts) > (2 if system else 1) else ""
        else:
            cmd = parts[-1] if len(parts) > (6 if system else 5) else ""
        if cmd:
            out.append(Entry(f"cron: {path}", cmd, source=path))
    return out


def _linux(home: str, root: str = "/") -> list:
    out = []

    def r(p):
        return os.path.join(root, p.lstrip("/"))
    for p in [r("/etc/crontab")] + sorted(glob.glob(r("/etc/cron.d/*"))):
        out += _cron_lines(p, system=True)
    for p in sorted(glob.glob(r("/var/spool/cron/crontabs/*")) + glob.glob(r("/var/spool/cron/*"))):
        if os.path.isfile(p):
            out += _cron_lines(p, system=False)
    units = (glob.glob(r("/etc/systemd/system/*.service")) + glob.glob(r("/etc/systemd/system/*/*.service"))
             + glob.glob(os.path.join(home, ".config/systemd/user/*.service")))
    for p in sorted(set(units)):
        try:
            text = open(p, encoding="utf-8", errors="replace").read(1 << 20)
        except OSError:
            continue
        for m in re.finditer(r"^[ \t]*Exec(?:Start|StartPre|StartPost)[ \t]*=[ \t]*[-@+!:]*(.+)$", text, re.M):
            out.append(Entry(f"systemd: {p}", m.group(1).strip(), source=p))
    for p in sorted(glob.glob(os.path.join(home, ".config/autostart/*.desktop")) + glob.glob(r("/etc/xdg/autostart/*.desktop"))):
        try:
            text = open(p, encoding="utf-8", errors="replace").read(1 << 20)
        except OSError:
            continue
        for m in re.finditer(r"^Exec[ \t]*=[ \t]*(.+)$", text, re.M):
            out.append(Entry(f"autostart: {p}", m.group(1).strip(), source=p))
    for name in (".bashrc", ".bash_profile", ".profile", ".zshrc", ".bash_login", ".zprofile", ".zlogin",
                 ".config/fish/config.fish"):
        p = os.path.join(home, name)
        if os.path.isfile(p):
            out.append(Entry(f"shell start-up: {p}", p, source=p))
    system = [r(p) for p in ("/etc/rc.local", "/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zshrc",
                             "/etc/ld.so.preload")]
    # Scripts every login shell sources, and the ones run as root at each SSH login (motd).
    system += sorted(glob.glob(r("/etc/profile.d/*.sh")) + glob.glob(r("/etc/update-motd.d/*")))
    for p in system:
        if os.path.isfile(p):
            out.append(Entry(f"system start-up: {p}", p, source=p))
    out += _udev_entries(sorted(glob.glob(r("/etc/udev/rules.d/*.rules"))))
    out += _browser_extensions(browser_profiles(home))
    out += _ssh_forced_commands(os.path.join(home, ".ssh/authorized_keys"))
    if os.path.abspath(home) != os.path.abspath(r("/root")):
        out += _ssh_forced_commands(r("/root/.ssh/authorized_keys"))
    return out


def _udev_entries(paths: list) -> list:
    """RUN+= commands in local udev rules: run as root whenever a matching device appears."""
    out = []
    for p in paths:
        try:
            text = open(p, encoding="utf-8", errors="replace").read(1 << 20)
        except OSError:
            continue
        for line in text.splitlines():
            if line.lstrip().startswith("#"):
                continue
            for m in re.finditer(r"\bRUN(?:\{(\w+)\})?\s*\+?=\s*\"([^\"]*)\"", line):
                cmd = m.group(2).strip()
                if cmd and m.group(1) in (None, "program"):        # RUN{builtin} names udev's own code
                    out.append(Entry(f"udev rule: {p}", cmd, source=p))
    return out


def _ssh_forced_commands(path: str) -> list:
    """command="..." options on SSH keys: run every time someone logs in with that key."""
    out = []
    try:
        text = open(path, encoding="utf-8", errors="replace").read(1 << 20)
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or re.match(r"(ssh-|ecdsa-|sk-)", line):
            continue        # a plain key, with no options in front
        # The options run up to the first space outside double quotes.
        quoted, end = False, len(line)
        for i, ch in enumerate(line):
            if ch == '"' and (i == 0 or line[i - 1] != "\\"):
                quoted = not quoted
            elif ch in " \t" and not quoted:
                end = i
                break
        options = line[:end]
        m = re.search(r'(?:^|[\s,])command="((?:[^"\\]|\\.)*)"', options)
        if m:
            out.append(Entry(f"SSH key command: {path}", m.group(1).replace('\\"', '"'), source=path))
    return out


# ---------------------------------------------------------------- Mac

def _mac(home: str, root: str = "/") -> list:
    """Launch agents and daemons, cron, login hooks, shell start-up files, browser extensions and
    SSH key commands. Apple's own launch items in /System are left out (the system volume is
    sealed), and so are login items, which macOS keeps in a database of its own."""
    import plistlib

    from . import launchd
    out = []

    def r(p):
        return os.path.join(root, p.lstrip("/"))
    places = [(os.path.join(home, "Library/LaunchAgents"), "launch agent"), (r("/Library/LaunchAgents"), "launch agent"),
              (r("/Library/LaunchDaemons"), "launch daemon")]
    for folder, kind in places:
        for p in sorted(glob.glob(os.path.join(folder, "*.plist"))):
            try:
                with open(p, "rb") as fh:
                    job = launchd.job(fh.read(launchd.MAX_SIZE + 1))
            except OSError:
                continue
            if job is None:
                continue
            program, args = launchd.program_and_args(job)
            command = " ".join(shlex.quote(a) for a in args) if args else program
            target = launchd.main_file(job)
            out.append(Entry(f"{kind}: {p}", command, program=r(target) if target.startswith("/") else "",
                             source=p))
    # /usr/lib/cron/tabs is a link to /var/at/tabs: read each crontab once.
    tabs = {os.path.realpath(p): p for p in sorted(glob.glob(r("/var/at/tabs/*")) + glob.glob(r("/usr/lib/cron/tabs/*")))}
    for p in sorted(tabs.values()):
        if os.path.isfile(p):
            out += _cron_lines(p, system=False)
    if os.path.isfile(r("/etc/crontab")):
        out += _cron_lines(r("/etc/crontab"), system=True)
    # Login and logout hooks: a script run as root at every login, set with
    # `defaults write com.apple.loginwindow LoginHook`. Long deprecated, still read.
    for p in (os.path.join(home, "Library/Preferences/com.apple.loginwindow.plist"),
              r("/Library/Preferences/com.apple.loginwindow.plist"),
              r("/var/root/Library/Preferences/com.apple.loginwindow.plist")):
        try:
            with open(p, "rb") as fh:
                prefs = plistlib.loads(fh.read(1 << 20))
        except Exception:  # noqa: BLE001 - missing, unreadable or not a property list
            continue
        for key in ("LoginHook", "LogoutHook"):
            hook = prefs.get(key) if isinstance(prefs, dict) else None
            if isinstance(hook, str) and hook.strip():
                out.append(Entry(f"{key}: {p}", hook.strip(),
                                 program=r(hook.strip()) if hook.strip().startswith("/") else "", source=p))
    for name in (".zshrc", ".zprofile", ".zlogin", ".zshenv", ".bash_profile", ".bashrc", ".profile"):
        p = os.path.join(home, name)
        if os.path.isfile(p):
            out.append(Entry(f"shell start-up: {p}", p, source=p))
    for p in (r("/etc/zshrc"), r("/etc/zprofile"), r("/etc/zshenv"), r("/etc/profile"), r("/etc/bashrc")):
        if os.path.isfile(p):
            out.append(Entry(f"system start-up: {p}", p, source=p))
    out += _browser_extensions(browser_profiles(home))
    out += _ssh_forced_commands(os.path.join(home, ".ssh/authorized_keys"))
    if os.path.abspath(home) != os.path.abspath(r("/var/root")):
        out += _ssh_forced_commands(r("/var/root/.ssh/authorized_keys"))
    return out


def collect(home: str | None = None, root: str = "/") -> list:
    """Every auto-start entry found; each with the program file it starts, where that exists."""
    if sys.platform == "win32":
        entries = _windows()
    elif sys.platform == "darwin":
        entries = _mac(home or os.path.expanduser("~"), root)
    else:
        entries = _linux(home or os.path.expanduser("~"), root)
    for e in entries:
        if not e.program:
            e.program = program_of(e.command)
    return entries


def files_to_scan(entries: list) -> list:
    seen, out = set(), []
    for e in entries:
        for p in (e.program, e.source):
            if p and p not in seen and os.path.isfile(p):
                seen.add(p)
                out.append(Path(p))
    return out
