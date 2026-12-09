"""Windows shell files that reach out to another computer: .url, .scf, .library-ms, .searchConnector-ms,
.theme and .appref-ms.

These are small text files Explorer acts on by itself. Attackers mail them (often in a zip) because
they carry no program at all:

- An Internet shortcut (.url) whose URL is a `file:` path on someone else's server opens a program
  from there when double-clicked; on unpatched Windows it slipped past SmartScreen (CVE-2024-21412).
  One whose URL uses `search-ms:` or another handler scheme opens a remote folder or starts a tool.
- An icon path on another computer (`IconFile=\\\\server\\x.ico` in a .url, .scf or desktop.ini)
  makes Explorer connect to that server as soon as the folder is shown, sending the Windows sign-in
  hash to whoever runs it, with no click needed.
- A library (.library-ms) or search connector (.searchConnector-ms) that points at a remote share
  or a WebDAV address shows the attacker's files as if they were a local folder; opening the
  file itself is also enough to leak the sign-in hash (CVE-2025-24054).

- A Windows theme (.theme, also inside a .themepack cabinet) whose wallpaper, visual style or
  other path is on another computer leaks the sign-in hash when opened or merely previewed
  (CVE-2024-21320, CVE-2024-38030).
- A ClickOnce shortcut (.appref-ms) downloads an app from a web server and starts it, which
  some malware uses as a one-click installer.

Only the file's text is read. A remote location is a UNC path (`\\\\server\\share`) or a WebDAV
address on any server but this computer. File links to this computer and web links are left alone.
"""
from __future__ import annotations

import re

from .analysis import Finding

MAX_SIZE = 256 << 10
GROUP = "shellfile"
# Schemes a shortcut can use to start a tool or open a remote folder instead of a web page.
HANDLER_SCHEMES = ("search-ms:", "search:", "ms-search:", "ms-msdt:", "ms-officecmd:", "mhtml:", "ms-appinstaller:",
                   "ms-cxh:", "ms-cxh-full:", "javascript:", "vbscript:", "its:", "ms-its:", "mk:@msitstore:")
RISKY_EXT = re.compile(r"\.(exe|scr|com|pif|cpl|dll|lnk|url|js|jse|vbs|vbe|wsf|wsh|hta|bat|cmd|ps1|msi|msc|"
                       r"jar|zip|iso|img|vhdx?|application|appref-ms|library-ms|searchconnector-ms)$", re.I)
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", ".", "?", ""}
# \\server\share or //server/share, with optional WebDAV suffixes (server@SSL@443\DavWWWRoot).
_UNC = re.compile(r"^(?:file:)?[\\/]{2,4}([^\\/\s\"'<>]+)[\\/]", re.I)
_SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*$")


def decode(data: bytes) -> str | None:
    """The file as text, if it is small UTF-8, UTF-16 or ANSI text."""
    if len(data) > MAX_SIZE or not data:
        return None
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8-sig", "replace")


def remote_host(location: str) -> str:
    """The server a path or file: URL points at, or "" if it is on this computer (or a web link)."""
    loc = location.strip().strip('"').strip()
    if loc.lower().startswith("file:"):
        rest = loc[5:]
        slashes = re.match(r"[\\/]*", rest).group(0)
        rest = rest[len(slashes):]
        if len(slashes) < 2 or len(slashes) == 3 or re.match(r"[A-Za-z]:", rest):
            return ""       # file:C:/x, file:///C:/x and file:///path are on this computer
        host = re.split(r"[\\/]", rest, maxsplit=1)[0]
    else:
        m = _UNC.match(loc)
        host = m.group(1) if m else ""
    host = host.split("@")[0].lower()
    if re.match(r"^[a-z]:$", host) or host in _LOCAL_HOSTS:
        return ""
    return host


def ini(text: str) -> dict:
    """{section: {key: value}} with lower-case section and key names."""
    out, section = {}, ""
    for line in text.splitlines():
        m = _SECTION.match(line)
        if m:
            section = m.group(1).strip().lower()
            out.setdefault(section, {})
        elif "=" in line and section:
            k, v = line.split("=", 1)
            out[section].setdefault(k.strip().lower(), v.strip())
    return out


def _hash_leak(kind: str, key: str, value: str, host: str) -> Finding:
    key = {"iconfile": "IconFile", "iconresource": "IconResource"}.get(key, key)
    return Finding("shellfile", f"{kind} loads its icon from another computer", 3,
                   f"{key}={value[:200]}: Explorer connects to {host} when the folder is shown and sends "
                   "the Windows sign-in hash", group=GROUP + "-icon")


def _ini_findings(text: str) -> list:
    sections = ini(text)
    out = []
    shortcut = sections.get("internetshortcut")
    if shortcut is not None:
        url = shortcut.get("url", "")
        host = remote_host(url)
        low = url.lower()
        if host:
            sev = 4
            what = "a program" if RISKY_EXT.search(url.rstrip("/\\")) else "a file"
            out.append(Finding("shellfile", f"Internet shortcut opens {what} from another computer", sev,
                               f"URL={url[:200]} (server {host})", group=GROUP))
        elif low.startswith(HANDLER_SCHEMES):
            out.append(Finding("shellfile", "Internet shortcut starts a Windows handler instead of a web page", 4,
                               f"URL={url[:200]}", group=GROUP))
        elif low.startswith("file:") and RISKY_EXT.search(url.rstrip("/\\")):
            out.append(Finding("shellfile", "Internet shortcut opens a program on this computer", 2,
                               f"URL={url[:200]}", group=GROUP))
        for key in ("iconfile", "iconresource"):
            value = shortcut.get(key, "")
            h = remote_host(value)
            if h:
                out.append(_hash_leak("Internet shortcut", key, value, h))
    shell = sections.get("shell")
    if shell is not None and "command" in shell:
        value = shell.get("iconfile", "")
        h = remote_host(value)
        if h:
            out.append(_hash_leak("Explorer command file (.scf)", "IconFile", value, h))
    folder = sections.get(".shellclassinfo")
    if folder is not None:
        for key in ("iconresource", "iconfile"):
            value = folder.get(key, "")
            h = remote_host(value)
            if h:
                out.append(_hash_leak("Folder settings file (desktop.ini)", key, value, h))
    autorun = sections.get("autorun")
    if autorun is not None:
        out += _autorun_findings(autorun)
    if "theme" in sections:
        for section, items in sections.items():
            for key, value in items.items():
                h = remote_host(value)
                if h:
                    out.append(Finding("shellfile", "Windows theme file loads a file from another computer", 3,
                                       f"[{section}] {key}={value[:200]}: Windows connects to {h} when the theme "
                                       "is opened or previewed and sends the sign-in hash (CVE-2024-21320)",
                                       group=GROUP + "-icon"))
                    return out
    return out


_AUTORUN_SCRIPT = re.compile(r"\.(vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|lnk|scr|pif|com)\b", re.I)


def _autorun_findings(autorun: dict) -> list:
    """autorun.inf on a disc or disk image: what AutoPlay offers to start when it is opened."""
    from .lnk import RISKY_ARGS, _INTERP
    for key in ("open", "shellexecute", "shell\\open\\command", "shell\\explore\\command"):
        cmd = autorun.get(key, "").strip()
        if not cmd:
            continue
        first = cmd.strip('"').split('"')[0].split(" ")[0]
        interp = _INTERP.search(first)
        if (interp and RISKY_ARGS.search(cmd)) or _AUTORUN_SCRIPT.search(first):
            return [Finding("shellfile", "AutoRun file starts a script or interpreter when the disc is opened", 4,
                            f"{key}={cmd[:200]}", group=GROUP)]
        return [Finding("shellfile", "AutoRun file starts a program when the disc is opened", 2,
                        f"{key}={cmd[:200]}: Windows offers it in AutoPlay for discs and disk images",
                        group=GROUP)]
    return []


# ClickOnce application reference (.appref-ms): one line, URL of the deployment manifest then its identity.
_APPREF = re.compile(r"^\s*(https?://[^\s#]+?\.application)#[^,\n]+,\s*Culture=", re.I)


def _appref_findings(text: str) -> list:
    m = _APPREF.match(text)
    if not m:
        return []
    url = m.group(1)
    host = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0].lower()
    return [Finding("shellfile", "ClickOnce shortcut installs and runs an app from a web server", 3,
                    f"{url[:200]} (server {host}): opening it downloads the app and starts it", group=GROUP)]


# ClickOnce deployment manifest (.application): where Windows downloads the app from.
_DEPLOY = re.compile(r"<deployment\b", re.I)
_CODEBASE = re.compile(r"<(deploymentProvider|dependentAssembly)\b[^>]*\bcodebase\s*=\s*\"([^\"]+)\"", re.I)


def _application_findings(text: str) -> list:
    if not (_DEPLOY.search(text) and "urn:schemas-microsoft-com:asm" in text):
        return []
    for _tag, url in _CODEBASE.findall(text):
        host = remote_host(url)
        if not host and re.match(r"https?://", url, re.I):
            host = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0].lower()
        if host and host not in _LOCAL_HOSTS:
            signed = "<Signature" in text or "<ds:Signature" in text
            return [Finding("shellfile", "ClickOnce deployment manifest installs and runs an app from another server",
                            3, f"{url[:200]} (server {host}){'' if signed else '; the manifest is not signed'}",
                            group=GROUP)]
    return []


_XML_KIND = re.compile(r"<(libraryDescription|searchConnectorDescription)\b", re.I)
_XML_URL = re.compile(r"<(url|simpleLocation)>\s*(?:<url>)?\s*([^<]+?)\s*<", re.I)
_XML_ICON = re.compile(r"<iconReference>\s*([^<]+?)\s*<", re.I)
XML_NAMES = {"librarydescription": "Windows library file (.library-ms)",
             "searchconnectordescription": "Search connector file (.searchConnector-ms)"}


def _xml_findings(text: str) -> list:
    m = _XML_KIND.search(text)
    if not m:
        return []
    kind = XML_NAMES[m.group(1).lower()]
    out = []
    for _tag, url in _XML_URL.findall(text):
        h = remote_host(url)
        if not h and re.match(r"https?://", url, re.I):
            h = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0].split("@")[0].lower()
            if h in _LOCAL_HOSTS:
                h = ""
        if h:
            out.append(Finding("shellfile", f"{kind} shows a folder from another computer", 4,
                               f"{url[:200]}: opening it lists files from {h} as if they were local, and "
                               "connects to it with the Windows sign-in hash", group=GROUP))
            break
    for icon in _XML_ICON.findall(text):
        h = remote_host(icon)
        if h:
            out.append(_hash_leak(kind, "iconReference", icon, h))
            break
    return out


def findings(data: bytes) -> list:
    head = data[:4096]
    if not (b"[" in head or b"<" in head or head[:2] in (b"\xff\xfe", b"\xfe\xff") or b".application#" in head):
        return []
    text = decode(data)
    if not text:
        return []
    low = text[:4096].lower()
    if "[internetshortcut]" in low or "[shell]" in low or "[.shellclassinfo]" in low or "[theme]" in low \
            or "[autorun]" in low:
        return _ini_findings(text)
    if ".application#" in low:
        return _appref_findings(text)
    if "librarydescription" in low or "searchconnectordescription" in low:
        return _xml_findings(text)
    if "<deployment" in text[:65536].lower():
        return _application_findings(text[:1 << 20])
    return []
