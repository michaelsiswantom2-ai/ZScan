"""WMI event subscriptions in MOF files: code that Windows runs again and again by itself.

A .mof file is compiled into the WMI repository with mofcomp.exe. An "instance of" an event filter
(__EventFilter), a consumer that runs something (CommandLineEventConsumer runs a command line,
ActiveScriptEventConsumer runs VBScript or JScript) and a __FilterToConsumerBinding that ties
them together make a permanent subscription: the command runs, as SYSTEM, every time the event
fires (at start-up, every few minutes, when a process starts). It survives restarts and leaves no
file in the usual auto-start places, which is why fileless malware likes it.

A MOF file that defines a command or script consumer and binds it to a filter is HIGH; one that
defines such a consumer without a binding in the same file is MED. The command or script text is
shown, and a script consumer's script is handed back to the scanner as a member. Nothing is
compiled.
"""
from __future__ import annotations

import re

from .analysis import Finding

MAX_SIZE = 8 << 20
_CONSUMER = re.compile(r"instance\s+of\s+(CommandLineEventConsumer|ActiveScriptEventConsumer)"
                       r"(?:\s+as\s+\$\w+)?\s*\{", re.I)
_BINDING = re.compile(r"instance\s+of\s+__FilterToConsumerBinding\b", re.I)
_PROPERTIES = ("commandlinetemplate", "executablepath", "scripttext", "scriptingengine")
_MARK = re.compile(r"\"|//|/\*")                # begins a string or a comment
_IN_STRING = re.compile(r"\\.|\"", re.S)
_BRACE = re.compile(r"[{}]")


def decode(data: bytes) -> str | None:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8-sig", "replace")


def _unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m.group(1), m.group(1)), s)


def consumers(text: str) -> list:
    """(class, {property: value}) for each command-line or script consumer defined."""
    code, strings = _split(text)
    out, at, passed = [], 0, 0          # passed: the strings in front of `at`
    while m := _CONSUMER.search(code, at):
        depth, end = 1, m.end()
        while depth and (brace := _BRACE.search(code, end)):
            depth += 1 if brace.group(0) == "{" else -1
            end = brace.end()
        if depth:                       # never closed: Windows refuses the file
            break
        passed += code.count("\0", at, m.end())
        props = {}
        for part in code[m.end():end - 1].split(";"):
            name, _, value = part.partition("=")
            first = passed + name.count("\0")
            passed = first + value.count("\0")
            if name.strip().lower() in _PROPERTIES and passed > first:
                props[name.strip().lower()] = _unescape("".join(strings[first:passed]))     # they are one string
        out.append((m.group(1), props))
        at = end
    return out


def _split(text: str) -> tuple[str, list[str]]:
    """The text without comments and with a NUL for each string, and the strings."""
    text = text.replace("\0", " ")
    code, strings, at = [], [], 0
    while m := _MARK.search(text, at):
        code.append(text[at:m.start()])
        start = at = m.end()
        if m.group(0) == '"':
            while (m := _IN_STRING.search(text, at)) and m.group(0) != '"':
                at = m.end()
            strings.append(text[start:m.start() if m else None])
            code.append("\0")
            at = m.end() if m else len(text)
        else:
            code.append(" ")
            end = "\n" if m.group(0) == "//" else "*/"
            at = text.find(end, at)
            at = at + len(end) if at >= 0 else len(text)
    code.append(text[at:])
    return "".join(code), strings


def analyse(data: bytes) -> tuple:
    """(findings, [(member name, script bytes)])."""
    if len(data) > MAX_SIZE or b"instance" not in data.replace(b"\0", b"")[:MAX_SIZE].lower():
        return [], []
    text = decode(data)
    if text is None or "EventConsumer" not in text:
        return [], []
    found = consumers(text)
    if not found:
        return [], []
    bound = bool(_BINDING.search(text))
    out, scripts = [], []
    for i, (cls, props) in enumerate(found, 1):
        if cls.lower() == "commandlineeventconsumer":
            what = props.get("commandlinetemplate") or props.get("executablepath") or "(no command line)"
        else:
            engine = props.get("scriptingengine", "VBScript").lower()
            what = f"{props.get('scriptingengine', 'VBScript')} script"
            if props.get("scripttext"):
                ext = "js" if "jscript" in engine or "javascript" in engine else "vbs"
                scripts.append((f"wmi-consumer-{i}.{ext}", props["scripttext"].encode("utf-8")))
        if bound:
            out.append(Finding("wmi", f"WMI event subscription runs {'a command' if 'Command' in cls else 'a script'} "
                               "by itself (persistence)", 4, f"{cls}: {what[:200]}", group="wmi"))
        else:
            out.append(Finding("wmi", f"MOF file defines a WMI {cls}", 3, f"{what[:200]}; no binding in this file",
                               group="wmi"))
    return out, scripts
