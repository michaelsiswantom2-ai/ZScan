"""Mac launch items: the property lists (.plist) that make launchd start a program by itself.

Launch agents (~/Library/LaunchAgents, /Library/LaunchAgents) start a program at every login,
launch daemons (/Library/LaunchDaemons) at every start-up, as root. Nearly all Mac malware that
stays on a computer does it with one of these. ZScan reads any property list that defines such a
job (XML or binary), wherever it is: on disk, in an installer package's payload, in an archive.

Warning signs: the program sits in a temporary, shared or hidden folder, or is itself hidden; the
job is a shell command written into the list itself, more so one that downloads or decodes code;
the job loads a library into the program it starts (DYLD_INSERT_LIBRARIES); or a job named like
Apple's own (com.apple.*) starts a program from outside the places macOS keeps its programs.
"""
from __future__ import annotations

import plistlib
import re
import shlex

from . import xmltags
from .analysis import Finding
from .search import behind

MAX_SIZE = 1 << 20
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish"}
INTERPRETERS = {"python", "python2", "python3", "perl", "ruby", "osascript", "node", "php"}
# Downloading, decoding, or a shell wired to a network connection.
_FETCH = re.compile(r"\b(?:curl|wget|nscurl)\b|\bbase64\s+(?:-d|-D|--decode)\b|\bb64decode\b|\bdecode_base64\b|"
                    r"\bxxd\s+-r\b|\burlopen\b|\burllib\b|/dev/tcp/", re.I)
_OPENSSL, _DECODES = re.compile(r"\bopenssl\s+(?:enc|base64)\b", re.I), re.compile(r"\s-d\b", re.I)
# Where macOS and Apple's apps keep the programs their launch items start (/usr/local is not one).
APPLE_PLACES = ("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/", "/Library/Application Support/Apple/",
                "/Applications/", "/Library/Developer/", "/private/var/db/com.apple.")
_TEMP = re.compile(r"^(?:/private)?/(?:tmp|var/tmp|var/folders)/|^/users/shared/", re.I)
# Hidden folders at the top of a home folder that developer tools install programs into
# (version managers, toolchains, container tools). Launch items that start programs from them
# are common and ordinary: pm2 under nvm, a cargo-installed server.
TOOL_FOLDERS = {".nvm", ".volta", ".fnm", ".nodenv", ".bun", ".deno", ".pyenv", ".rbenv", ".rvm", ".asdf",
                ".sdkman", ".jenv", ".goenv", ".cargo", ".rustup", ".local", ".npm-global", ".docker", ".orbstack",
                ".colima", ".lima", ".rd", ".dotnet", ".juliaup", ".pm2", ".nix-profile", ".gem", ".rye", ".pixi"}


def job(data: bytes) -> dict | None:
    """The job a launchd property list defines, or None if the data is not one."""
    if not data or len(data) > MAX_SIZE:
        return None
    if not (data.startswith(b"bplist00") or xmltags.root(data) == "plist"):
        return None
    try:
        value = plistlib.loads(data)
    except Exception:  # noqa: BLE001 - not a property list, or one plistlib refuses
        # It refuses a comment in front, and a document type with declarations. macOS passes over them.
        xml = xmltags.decode(data)
        try:
            value = plistlib.loads(xml[xmltags.front(xml):].encode("utf-8", "replace"))
        except Exception:  # noqa: BLE001 - damaged, or the entities declared are used
            return None
    if not isinstance(value, dict) or not isinstance(value.get("Label"), str):
        return None
    if not isinstance(value.get("Program"), str) and not isinstance(value.get("ProgramArguments"), list):
        return None
    return value


def program_and_args(j: dict) -> tuple[str, list]:
    args = [a for a in j.get("ProgramArguments") or [] if isinstance(a, str)]
    program = j["Program"] if isinstance(j.get("Program"), str) else (args[0] if args else "")
    return program, args


def _name(program: str) -> str:
    return program.rsplit("/", 1)[-1].lower()


def _is_interpreter(program: str) -> bool:
    return _name(program) in SHELLS or _name(program).rstrip("0123456789.") in INTERPRETERS


def _inline(program: str, args: list) -> str:
    """The command written into the job (sh -c "...", python -c "...", osascript -e "..."), if any."""
    if not _is_interpreter(program):
        return ""
    for i, a in enumerate(args[1:], 1):
        if a == "-e":
            return " ".join(args[i + 1:])
        if a == "-c" or _name(program) in SHELLS and re.fullmatch(r"-[a-z]*c", a):
            return args[i + 1] if i + 1 < len(args) else ""
    return ""


def _first_word(command: str) -> str:
    """The program an inline command starts, when it names one by its full path."""
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    return words[0] if words and words[0].startswith("/") else ""


def main_file(j: dict) -> str:
    """The file a job runs: its program, or what it hands a shell or interpreter to run."""
    program, args = program_and_args(j)
    if _is_interpreter(program):
        command = _inline(program, args)
        if command:
            return _first_word(command) or program
        for a in args[1:]:
            if a.startswith("/"):
                return a
    return program


def place(path: str) -> str:
    """Why the folder a program sits in is a warning sign, or "" if it isn't."""
    if _TEMP.match(path):
        return "from a temporary or shared folder"
    parts = path.split("/")
    hidden = [i for i, p in enumerate(parts) if p.startswith(".") and p not in (".", "..")]
    if not hidden:
        return ""
    if hidden == [len(parts) - 1]:
        return "that is hidden (its name starts with a dot)"
    home = len(parts) > 3 and parts[1].lower() == "users"
    if home and hidden[0] == 3 and parts[3] in TOOL_FOLDERS and hidden[1:] in ([], [len(parts) - 1]):
        return ""       # a developer tool's own folder
    return "from a hidden folder"


def findings(data: bytes) -> list[Finding]:
    j = job(data)
    if j is None:
        return []
    label = j["Label"][:120]
    program, args = program_and_args(j)
    inline = _inline(program, args)
    out = []
    paths = [program] + [a for a in args[1:] if a.startswith("/") and a != inline]
    if inline:
        paths.append(_first_word(inline))
    for path in filter(None, paths):
        why = place(path)
        if why:
            out.append(Finding("launchd", f"Launch item starts a program {why}", 3, f"{label}: {path[:200]}"))
            break
    if inline:
        if _FETCH.search(inline) or behind(_OPENSSL, "\n", _DECODES, inline):
            out.append(Finding("launchd", "Launch item runs a command that downloads or decodes code", 4,
                               f"{label}: {inline[:200]}"))
        else:
            out.append(Finding("launchd", "Launch item runs a command written into it", 2, f"{label}: {inline[:200]}"))
    env = j.get("EnvironmentVariables")
    if isinstance(env, dict) and isinstance(env.get("DYLD_INSERT_LIBRARIES"), str):
        out.append(Finding("launchd", "Launch item loads a library into the program it starts", 3,
                           f"{label}: DYLD_INSERT_LIBRARIES={env['DYLD_INSERT_LIBRARIES'][:200]}"))
    target = main_file(j)
    if label.lower().startswith("com.apple.") and target.startswith("/") and (
            not target.startswith(APPLE_PLACES) or target.startswith("/usr/local/")):
        out.append(Finding("launchd", "Launch item poses as part of macOS", 3,
                           f"{label} starts {target[:200]}, outside the folders macOS keeps its programs in"))
    return out
