"""Report formats besides plain text: SARIF 2.1.0 (for code-scanning dashboards such as GitHub's)
and a self-contained HTML page (for people).

Both list only the files worth a look: flagged, unreadable or not fully scanned. A whole-drive scan
has close to a million clean files, and a report that lists them all hides the few that matter.
Everything that comes from a scanned file (names, rule titles, matched text) is escaped: a file
can be named `<script>` on purpose, and the HTML page also forbids scripts outright. `shown` does
the same for the terminal and the text report.
"""
from __future__ import annotations

import html
import json
import os
import re
from pathlib import Path

from . import __version__

SEV_LABEL = {1: "INFO", 2: "LOW", 3: "MED", 4: "HIGH", 5: "CRIT"}
SARIF_LEVEL = {1: "note", 2: "note", 3: "warning", 4: "error", 5: "error"}
VERDICT_RANK = {"malicious": 0, "suspicious": 1, "error": 2, "clean": 3, "skipped": 4}
INFO_URI = "https://github.com/michaelsiswantom2-ai/zscan"
NOT_FULLY_SCANNED = "zscan/not-fully-scanned"
UNREADABLE = "zscan/unreadable"


def worth_listing(rep) -> bool:
    """Kept for the SARIF and HTML reports: anything but a quiet, fully scanned clean file."""
    return any(n.verdict in ("malicious", "suspicious", "error") or n.unscanned for n in rep.iter_tree())


def rule_id(f) -> str:
    """A stable id per kind of finding: its source plus its title, without the variable part."""
    slug = re.sub(r"[^a-z0-9]+", "-", f.title.lower()).strip("-")[:80] or "finding"
    return f"{f.source}/{slug}"


def _uri(path: str) -> str:
    try:
        return Path(os.path.abspath(path)).as_uri()
    except ValueError:      # odd names the URI form cannot hold
        return path.replace(os.sep, "/")


# Characters that act instead of being shown: control characters, line separators, and the marks that
# turn the reading direction (all that Unicode calls bidirectional controls). Halves of characters are
# here too: Python has them for bytes in a file name that are no text, and no output can hold them.
_ACTING = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


def shown(text) -> str:
    """Text from a scanned file, safe to print as part of a line. A file can be named so that printing
    the name wipes the warning about it, adds a line such as "CLEAN", or reads backwards; the
    characters that do so become escapes such as \\x1b."""
    return _ACTING.sub(lambda m: ascii(m[0])[1:-1], str(text))


# ------------------------------------------------------------------------------------------- SARIF

def to_sarif(reports: list, summary: dict) -> dict:
    rules: dict = {}
    results = []

    def add_rule(rid: str, text: str, sev: int) -> None:
        if rid not in rules:
            rules[rid] = {"id": rid, "name": rid.split("/", 1)[-1],
                          "shortDescription": {"text": text},
                          "defaultConfiguration": {"level": SARIF_LEVEL[sev]},
                          "properties": {"severity": SEV_LABEL[sev]}}

    for top in reports:
        location = {"physicalLocation": {"artifactLocation": {"uri": _uri(top.path)}}}
        for node in top.iter_tree():
            where = dict(location)
            if node is not top:     # an archive member: the archive is the file, the member a logical place
                where["logicalLocations"] = [{"fullyQualifiedName": node.path, "kind": "member"}]
            base = {"locations": [where],
                    "properties": {"zscanVerdict": node.verdict, "zscanScore": node.score,
                                   "sha256": node.hashes.get("sha256", "")}}
            for f in node.findings:
                if f.severity < 2:
                    continue
                rid = rule_id(f)
                add_rule(rid, f.title, f.severity)
                text = f.title + (f" ({f.detail})" if f.detail else "") + f" in {node.path}"
                r = dict(base, ruleId=rid, level=SARIF_LEVEL[f.severity], message={"text": text})
                if f.not_counted:
                    r["suppressions"] = [{"kind": "external", "justification": f.not_counted}]
                results.append(r)
            if node.error:
                add_rule(UNREADABLE, "File could not be read", 2)
                results.append(dict(base, ruleId=UNREADABLE, level="note",
                                    message={"text": f"{node.path}: {node.error}"}))
            if node.unscanned:
                add_rule(NOT_FULLY_SCANNED, "Part of the file was not checked", 2)
                results.append(dict(base, ruleId=NOT_FULLY_SCANNED, level="note",
                                    message={"text": f"{node.path} not fully scanned: "
                                             + "; ".join(node.unscanned)}))
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "zscan", "version": __version__, "informationUri": INFO_URI,
                                "rules": list(rules.values())}},
            "results": results,
            "invocations": [{"executionSuccessful": not summary.get("stopped_early"),
                             "properties": {"summary": summary}}],
        }],
    }


def write_sarif(reports: list, summary: dict, out) -> None:
    json.dump(to_sarif(reports, summary), out, indent=2)
    print(file=out)


# -------------------------------------------------------------------------------------------- HTML

CSS = """
body{font:14px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;color:#1d1d1f}
h1{font-size:1.5rem;margin-bottom:.2rem} h2{font-size:1.15rem;margin-top:2rem}
.meta{color:#666} table{border-collapse:collapse;width:100%} td,th{text-align:left;padding:.3rem .5rem;
vertical-align:top;border-bottom:1px solid #e5e5e5} .file{border:1px solid #ddd;border-radius:6px;
margin:.8rem 0;padding:.6rem .8rem} .path{font-family:ui-monospace,monospace;word-break:break-all}
.v{display:inline-block;font-weight:600;padding:0 .45rem;border-radius:4px;margin-right:.5rem}
.malicious{background:#fde2e1;color:#a40e0b} .suspicious{background:#fff1c2;color:#7a5500}
.error{background:#efe3f7;color:#5d2a7e} .clean{background:#e3f4e4;color:#1c6b26}
.skipped{background:#eee;color:#555} .sev{font-family:ui-monospace,monospace;font-weight:600}
.s5,.s4{color:#a40e0b} .s3{color:#7a5500} .s2,.s1{color:#666} .nc{color:#888}
.gap{color:#5d2a7e} small{color:#666} table[style]{width:calc(100% - 1.2rem)}
@media (prefers-color-scheme:dark){body{background:#161618;color:#e8e8ea}td,th{border-color:#333}
.file{border-color:#333}.meta,small{color:#999}}
"""


def _e(s) -> str:
    return html.escape(shown(s), quote=True)


def _file_block(top) -> str:
    parts = [f'<div class="file"><div><span class="v {_e(top.verdict)}">{_e(top.verdict.upper())}</span>'
             f'score {top.score} &nbsp;<span class="path">{_e(top.path)}</span></div>']
    for node in top.iter_tree():
        if node is not top:
            if node.verdict == "clean" and not node.unscanned and not node.findings:
                continue
            parts.append(f'<div style="margin-left:1.2rem"><span class="v {_e(node.verdict)}">'
                         f'{_e(node.verdict.upper())}</span><span class="path">{_e(node.path)}</span></div>')
        indent = ' style="margin-left:1.2rem"' if node is not top else ""
        sig = node.signature or {}
        info = (f"type {_e(node.file_type)}, {node.size:,} bytes, entropy {node.entropy}, "
                f"sha256 {_e(node.hashes.get('sha256', ''))}"
                + (f", signature {_e(sig.get('status'))}" + (f" ({_e(sig['signer'])})" if sig.get("signer") else "")
                   if sig else ""))
        parts.append(f"<div{indent}><small>{info}</small></div>")
        if node.error:
            parts.append(f'<div{indent} class="gap">! {_e(node.error)}</div>')
        if node.findings:
            rows = []
            for f in sorted(node.findings, key=lambda f: -f.severity):
                if f.severity < 2:
                    continue
                nc = f' <span class="nc">[not counted: {_e(f.not_counted)}]</span>' if f.not_counted else ""
                rows.append(f'<tr><td class="sev s{f.severity}">{SEV_LABEL[f.severity]}</td>'
                            f"<td>{_e(f.title)}{nc}</td><td><small>{_e(f.detail)}</small></td></tr>")
            if rows:
                parts.append(f"<table{indent}>" + "".join(rows) + "</table>")
        for gap in node.unscanned:
            parts.append(f'<div{indent} class="gap">~ not fully scanned: {_e(gap)}</div>')
    parts.append("</div>")
    return "\n".join(parts)


def _list_section(title: str, items: list, limit: int = 200) -> str:
    if not items:
        return ""
    rows = "".join(f'<li class="path">{_e(i)}</li>' for i in items[:limit])
    more = f"<p><small>... and {len(items) - limit:,} more</small></p>" if len(items) > limit else ""
    return f"<h2>{_e(title)} ({len(items):,})</h2><ul>{rows}</ul>{more}"


def _warning_items(extra: dict) -> tuple:
    """Running processes and auto-start entries with warning signs, one line each."""
    procs, autoruns = [], []
    for p in extra.get("processes", []):
        signs = [f"[{SEV_LABEL[f['severity']]}] {f['title']}" + (f" ({f['detail']})" if f.get("detail")
                 and f["detail"] != p.get("exe") else "") for f in p.get("findings", []) if f["severity"] >= 2]
        signs += [f"{x['kind']} found {x['verdict'].upper()}: {x['path']}" for x in p.get("flagged_files", [])]
        if signs:
            procs.append(f"{p['pid']}  {p.get('exe') or p.get('name', '')}: " + "; ".join(signs))
    for e in extra.get("autoruns", []):
        if e.get("findings"):
            autoruns.append(f"{e['where']}: {e['command'][:300]} -- "
                            + "; ".join(f"[{SEV_LABEL[f['severity']]}] {f['title']}" for f in e["findings"]))
    return procs, autoruns


def to_html(reports: list, summary: dict, extra: dict, scanned: str, took: str) -> str:
    counts = [(k, summary.get(k, 0)) for k in ("malicious", "suspicious", "error", "clean", "skipped")]
    total = sum(n for _, n in counts)
    tiles = "".join(f'<td><span class="v {k}">{k.upper()}</span> {n:,}</td>' for k, n in counts)
    flagged = sorted(reports, key=lambda r: (VERDICT_RANK.get(r.verdict, 9), -r.score, r.path))
    notes = []
    if summary.get("partly_scanned"):
        notes.append(f"{summary['partly_scanned']:,} file(s) not fully scanned (listed below with ~).")
    if summary.get("signed_not_flagged"):
        notes.append(f"{summary['signed_not_flagged']:,} validly signed program(s) with only general warning "
                     "signs not flagged.")
    if summary.get("stopped_early"):
        notes.append(f"STOPPED EARLY: {summary['stopped_early']}. Files after that point were not scanned.")
    procs, autoruns = _warning_items(extra)
    body = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        # No scripts, no network: the page only shows text taken from scanned files.
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>zscan report: {_e(scanned)}</title><style>{CSS}</style></head><body>",
        "<h1>zscan report</h1>",
        f'<p class="meta">zscan {_e(__version__)} &middot; {_e(scanned)} &middot; {total:,} files in {_e(took)}. '
        "Static scan only: no file was run.</p>",
        f"<table><tr>{tiles}</tr></table>",
        "".join(f"<p>{_e(n)}</p>" for n in notes),
        f"<h2>Files worth a look ({len(flagged):,})</h2>",
        "<p><small>Malicious and suspicious files first. Findings marked \"not counted\" were listed but did "
        "not change the verdict. Nothing has been deleted or moved.</small></p>" if flagged
        else "<p>No file was flagged.</p>",
        "\n".join(_file_block(r) for r in flagged),
        _list_section("Running programs with warning signs", procs),
        _list_section("Starts automatically, with a risky command line", autoruns),
        _list_section("Folders that could not be opened", extra.get("unreadable_folders", [])),
        _list_section("Files that crashed a scan worker", extra.get("crashed_files", [])),
        _list_section("Skipped as zscan's own files", extra.get("own_files", [])),
        _list_section("Left out by --exclude", extra.get("excluded", [])),
        _list_section("Linux system folders left out (kernel views, no stored files)",
                      extra.get("system_folders", [])),
        _list_section("Folders with cloud-only files (not downloaded, not scanned)",
                      [f"{k} ({v:,})" for k, v in extra.get("cloud_only_folders", {}).items()]),
        "</body></html>",
    ]
    return "\n".join(b for b in body if b)


def write_html(reports: list, summary: dict, extra: dict, scanned: str, took: str, out) -> None:
    out.write(to_html(reports, summary, extra, scanned, took))
    out.write("\n")
