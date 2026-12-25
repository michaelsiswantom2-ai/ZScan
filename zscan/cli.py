"""Command-line interface: zscan PATH [PATH...]"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from . import __version__, intel, reports as report_formats
from .config import cache_dir
from .ml.model import DEFAULT_THRESHOLD, MODEL_LABELS, MlScorer, MlUnavailable, update_models
from . import autoruns as autoruns_mod
from . import processes as processes_mod
from . import cryptokeys
from . import quarantine as quarantine_mod
from . import seen as seen_files
from .reports import shown
from .watch import Watcher
from .signature import VALID as SIGNED_OK
from .scanner import CLOUD_ONLY, CRASHED, OWN_FILE, Scanner, WorkerCrashed, remember_report
from .yara_engine import FORGE_PACKS, YaraEngine, update_community

SEV_LABEL = {1: "INFO", 2: "LOW", 3: "MED", 4: "HIGH", 5: "CRIT"}
COLORS = {"clean": "\033[32m", "suspicious": "\033[33m", "malicious": "\033[31m", "error": "\033[35m", "skipped": "\033[90m"}
RESET = "\033[0m"
PROGRESS_EVERY = 30.0       # seconds between --progress lines


RULES_STALE_DAYS = 30     # YARA-Forge publishes new rules every week or so


def _say(line: str, out=None) -> None:
    """Print a line with text in it that is not ZScan's own (a file's name, a server's answer), so
    that nothing in that text can act on the terminal."""
    print(shown(line), file=out)


def render_text(rep, verbose: bool, color: bool) -> str:
    v = rep.verdict
    tag = f"{COLORS[v]}{v.upper():10}{RESET}" if color else f"{v.upper():10}"
    return f"{tag} " + "\n".join(map(shown, _text_lines(rep, verbose)))


def _text_lines(rep, verbose: bool) -> list:
    lines = [f"score={rep.score:3d}  {rep.path}"]
    if rep.error:
        return lines + [f"    ! {rep.error}"]
    if rep.skipped:
        return lines + [f"    - skipped: {rep.skipped}"]
    if verbose or rep.verdict != "clean":
        sig = rep.signature
        signed = ""
        if sig:
            signed = f" signature={sig['status']}" + (f" ({sig['signer']})" if sig.get("signer") else "")
        lines.append(f"    type={rep.file_type} size={rep.size} entropy={rep.entropy} "
                     f"sha256={rep.hashes.get('sha256', '')}{signed}")
        if rep.origin:
            o = rep.origin
            lines.append("    from the " + o.get("zone", "internet") + (f": {o['downloaded_from']}" if o.get("downloaded_from") else "")
                         + (f"  (page {o['page']})" if o.get("page") else ""))
        for f in rep.findings:
            if f.severity == 1 and not verbose:
                continue
            detail = f"  ({f.detail})" if f.detail else ""
            uncounted = f"  [not counted: {f.not_counted}]" if f.not_counted else ""
            lines.append(f"    [{SEV_LABEL[f.severity]:4}] {f.title}{detail}{uncounted}")
    if rep.unscanned:
        # Say so even for "clean" files: a gap in coverage should never be silent.
        gaps = rep.unscanned[:3]
        more = len(rep.unscanned) - len(gaps)
        lines.append("    ~ not fully scanned: " + "; ".join(gaps) + (f" (+{more} more)" if more else ""))
    return lines


def to_dict(rep) -> dict:
    d = asdict(rep)
    d.pop("children")
    d.update(score=rep.score, verdict=rep.verdict)
    if rep.children:
        d["members"] = [to_dict(c) for c in rep.children]
    return d


def run_update(pack: str) -> int:
    ok = True
    try:
        meta = update_community(pack)
        _say(f"YARA-Forge '{meta['pack']}' rules: {meta['rules']} rules, "
             f"version {meta['version'] or '?'} ({meta['created'] or 'unknown date'})")
    except Exception as e:  # noqa: BLE001 - report any failure and carry on
        _say(f"error: could not update YARA-Forge rules: {e}", sys.stderr)
        ok = False
    try:
        path, n = intel.update_bazaar_list()
        print(f"MalwareBazaar recent hashes: {n} saved to {path}")
    except intel.NoAuthKey as e:
        print(f"note: skipped the MalwareBazaar hash list: {e}", file=sys.stderr)
    except Exception as e:  # noqa: BLE001
        _say(f"warning: could not fetch MalwareBazaar hash list: {e}", sys.stderr)
    print(f"Cache folder: {cache_dir()}")
    return 0 if ok else 3


def run_update_ml() -> int:
    try:
        metas = update_models()
    except MlUnavailable as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    except Exception as e:  # noqa: BLE001 - report any failure, e.g. no network
        _say(f"error: could not download the ML models: {e}", sys.stderr)
        return 3
    for kind, m in metas.items():
        print(f"EMBER2024 {MODEL_LABELS[kind]} model: {m['trees']} trees, {m['bytes'] / 1e6:.1f} MB, "
              f"sha256 {m['sha256'][:16]}...")
    print(f"Cache folder: {cache_dir()}")
    return 0


def read_path_list(path: Path) -> list:
    """Paths listed one per line. PowerShell 5 writes UTF-16 with `>` and UTF-8 with a BOM with
    `Set-Content -Encoding utf8`, so both are read."""
    raw = path.read_bytes()
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    return [Path(line.strip()) for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="zscan", description="Prototype static malware scanner "
                                 "(YARA + heuristics). Never executes scanned files.")
    ap.add_argument("paths", nargs="*", type=Path, help="files or directories to scan")
    ap.add_argument("--files-from", type=Path, metavar="FILE",
                    help="also scan the files and directories listed in FILE, one per line "
                         "(UTF-8 or UTF-16; blank lines and lines starting with # are ignored)")
    ap.add_argument("-r", "--rules", action="append", type=Path,
                    help="YARA rule file or directory (repeatable; replaces the bundled rules)")
    ap.add_argument("--no-community", action="store_true",
                    help="don't load downloaded YARA-Forge rules")
    ap.add_argument("--update", action="store_true",
                    help="download community YARA rules (YARA-Forge) and the MalwareBazaar "
                         "recent-hash list into the cache, then exit unless paths are given")
    ap.add_argument("--rule-pack", choices=FORGE_PACKS, default="core",
                    help="YARA-Forge package for --update (default core; full is noisier)")
    ap.add_argument("--ml", action="store_true",
                    help="also score ELF, PDF and APK files with machine-learning models trained on the "
                         "EMBER2024 dataset (needs `pip install 'zscan[ml]'` and `zscan --update-ml`). "
                         "A statistical guess about unseen files: it adds hints, never a verdict on its own.")
    ap.add_argument("--ml-threshold", type=float, default=None, metavar="T",
                    help=f"model score from which a file is reported as suspicious (0.5 to 1, default "
                         f"{DEFAULT_THRESHOLD}); scores up to 0.09 below it are reported as a weak hint")
    ap.add_argument("--update-ml", action="store_true",
                    help="download the EMBER2024 ELF, PDF and APK models (about 11 MB, Hugging Face) "
                         "into the cache, then exit unless paths are given")
    ap.add_argument("--no-unpack", action="store_true", help="don't look inside archives, installers, saved email, PDFs or media files")
    ap.add_argument("--no-signatures", action="store_true",
                    help="don't check Windows signatures: signed programs then count like unsigned ones")
    ap.add_argument("--hashlist", action="append", type=Path, default=[],
                    help="file of known-bad hashes, one per line (repeatable)")
    ap.add_argument("--intel", action="store_true",
                    help="look up SHA-256 hashes online: CIRCL hashlookup, plus MalwareBazaar "
                         "and VirusTotal when MALWAREBAZAAR_API_KEY / VT_API_KEY are set. "
                         "Only hashes are sent, never file contents.")
    ap.add_argument("-j", "--jobs", type=int, default=1, metavar="N",
                    help="scan with N worker processes (0 = one per CPU core; default 1)")
    ap.add_argument("--json", action="store_true", help="emit JSON report (same as --format json)")
    ap.add_argument("--format", choices=("text", "json", "sarif", "html"), default=None,
                    help="report format: text (default), json (every file), sarif (SARIF 2.1.0 for "
                         "code-scanning tools) or html (a page to open in a browser); sarif and html "
                         "list only flagged, unreadable and not fully scanned files")
    ap.add_argument("-v", "--verbose", action="store_true", help="show details for clean files too")
    ap.add_argument("-q", "--quiet", action="store_true", help="only print non-clean files")
    ap.add_argument("--max-size", type=int, default=64, help="skip files larger than N MiB (default 64)")
    ap.add_argument("-o", "--output", type=Path, metavar="FILE",
                    help="write the report to FILE (UTF-8) instead of the screen; the summary is shown too")
    ap.add_argument("--exclude", action="append", default=[], metavar="PATTERN",
                    help="leave out files and folders matching PATTERN (repeatable). Without a slash "
                         "it matches a name anywhere (node_modules, *.iso); with one, the whole path "
                         "(*/build/*, C:\\Games\\*). Everything left out is counted in the summary")
    ap.add_argument("--skip-unchanged", action="store_true",
                    help="don't read files again that scanned clean last time and have not changed since "
                         "(same size, times and rules; at most 30 days ago). Makes repeat scans of a "
                         "drive much faster; see the README for what it can miss")
    ap.add_argument("--autoruns", action="store_true",
                    help="also list what starts by itself (Run keys, Startup folder, scheduled tasks; cron, "
                         "systemd, autostart, shell profiles; Mac launch agents and daemons), flag risky command "
                         "lines and scan the files they start. Read-only: nothing is changed or disabled")
    ap.add_argument("--processes", action="store_true",
                    help="also scan the programs running now and the libraries (DLLs) they have loaded, and flag "
                         "disguises: Windows system program names in the wrong folder or misspelt, programs "
                         "running from Temp, Downloads or the top of AppData; on Linux programs running from "
                         "memory, deleted files or /tmp, and fake kernel threads. Read-only: nothing is stopped")
    ap.add_argument("--keys", action="store_true",
                    help="audit crypto keys and certificates instead of scanning for malware: flag short or "
                         "broken RSA keys (ROCA, close primes, shared primes), DSA and small curves, and note "
                         "which keys are not quantum-safe. Without paths it looks in ~/.ssh and the system's "
                         "SSH and TLS folders. Read-only; exits 1 if a weak key is found, 2 if a broken one")
    ap.add_argument("--watch", action="store_true",
                    help="keep watching the given folders and scan each file that arrives or changes, "
                         "once it has stopped changing (until Ctrl-C); for folders like Downloads")
    ap.add_argument("--interval", type=float, default=5.0, metavar="SECONDS",
                    help="with --watch: seconds between looks at the folders (default 5)")
    ap.add_argument("--scan-existing", action="store_true",
                    help="with --watch: scan the files already there too, not only new ones")
    ap.add_argument("--quarantine", action="store_true",
                    help="move files found malicious into ZScan's quarantine folder (scrambled, restorable); "
                         "never suspicious files or files in system folders")
    ap.add_argument("--quarantine-list", action="store_true", help="list quarantined files and exit")
    ap.add_argument("--restore", metavar="ID", help="put a quarantined file back where it was, and exit")
    ap.add_argument("--restore-to", metavar="PATH", help="with --restore: put it here instead")
    ap.add_argument("--quarantine-delete", metavar="ID", help="delete a quarantined file for good, and exit")
    ap.add_argument("--progress", action="store_true",
                    help=f"print a progress line to stderr every {PROGRESS_EVERY:g} seconds (for long scans)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=f"zscan {__version__}")
    a = ap.parse_args(argv)
    if a.json and a.format not in (None, "json"):
        ap.error("--json and --format %s don't go together" % a.format)
    a.format = "json" if a.json else (a.format or "text")
    a.json = a.format != "text"     # every structured format keeps the screen free of notes
    _never_fail_on_odd_names()
    if a.files_from:
        try:
            a.paths += read_path_list(a.files_from)
        except (OSError, UnicodeError) as e:
            ap.error(f"--files-from: cannot read {a.files_from}: {getattr(e, 'strerror', None) or e}")

    if a.restore_to and not a.restore:
        ap.error("--restore-to only makes sense together with --restore")
    if a.quarantine_list or a.restore or a.quarantine_delete:
        return _quarantine_command(a)
    if a.keys:
        if a.autoruns or a.processes or a.watch or a.quarantine:
            ap.error("--keys runs on its own, without --autoruns, --processes, --watch or --quarantine")
        return _keys_command(a)
    code = 0
    if a.update:
        code = run_update(a.rule_pack)
    if a.update_ml:
        code = max(code, run_update_ml())
    if (a.update or a.update_ml) and not a.paths and not a.autoruns and not a.processes:
        return code
    a.given = list(a.paths)     # what was asked for by name, for the report's heading
    a.autorun_entries = []
    if a.autoruns:
        if a.watch:
            ap.error("--autoruns and --watch don't go together")
        a.autorun_entries = autoruns_mod.collect()
        a.paths += autoruns_mod.files_to_scan(a.autorun_entries)
        if not a.paths:
            print("note: no auto-start entries with files to scan were found", file=sys.stderr)
    a.procs, a.process_files = [], {}
    if a.processes:
        if a.watch:
            ap.error("--processes and --watch don't go together")
        try:
            a.procs = processes_mod.collect()
        except (processes_mod.NotSupported, OSError) as e:
            print(f"error: --processes: {e}", file=sys.stderr)
            return 3
        queued = {os.path.normcase(os.path.abspath(p)) for p in a.paths}
        for f in processes_mod.files_to_scan(a.procs):
            a.process_files[os.path.normcase(str(f))] = None    # filled in with what the scan finds
            if os.path.normcase(os.path.abspath(f)) not in queued:
                a.paths.append(f)
    if not a.paths and not a.autoruns and not a.processes:
        ap.error("give at least one file or directory to scan (or --update / --update-ml)")
    if (a.interval != 5.0 or a.scan_existing) and not a.watch:
        ap.error("--interval and --scan-existing only make sense together with --watch")
    if a.watch and a.format in ("sarif", "html"):
        ap.error("--watch writes text or JSON Lines (--json), not %s" % a.format)
    if a.watch and not a.interval > 0:
        ap.error("--interval must be more than 0 seconds")
    if a.ml_threshold is not None and not a.ml:
        ap.error("--ml-threshold only makes sense together with --ml")

    engine = YaraEngine(a.rules, community=not a.no_community)
    if engine.error:
        print(f"warning: {engine.error}", file=sys.stderr)
    if engine.community is None and not a.no_community and not a.json:
        print("note: community YARA rules not installed; run `zscan --update` to add them",
              file=sys.stderr)

    age = engine.community_age_days()
    if age is not None and age > RULES_STALE_DAYS and not a.json:
        print(f"note: the community YARA rules are {age} days old; run `zscan --update` for the latest",
              file=sys.stderr)
    a.rules_age = age

    hash_list = None
    lists = a.hashlist + intel.default_hash_lists()
    if lists:
        hash_list = intel.HashList(lists)
    online = intel.OnlineIntel() if a.intel else None
    if online and not a.json:
        print(f"intel: looking up hashes with {', '.join(online.sources)}", file=sys.stderr)

    scorer = None
    if a.ml:
        try:
            scorer = MlScorer(DEFAULT_THRESHOLD if a.ml_threshold is None else a.ml_threshold)
        except (MlUnavailable, ValueError) as e:
            print(f"error: --ml: {e}", file=sys.stderr)
            return 3
        if not a.json:
            print(f"ml: scoring {', '.join(MODEL_LABELS[k] for k in scorer.models)} files with EMBER2024 "
                  f"models (suspicious from {scorer.threshold:g})", file=sys.stderr)

    scanner = Scanner(engine, max_bytes=a.max_size * 1024 * 1024, unpack=not a.no_unpack,
                      hash_list=hash_list, online=online, ml=scorer, signatures=not a.no_signatures)

    scanner.exclude = a.exclude
    scanner.seen = None
    if a.skip_unchanged and not a.watch:
        if online:
            print("note: --skip-unchanged is off with --intel: online answers can change for any file",
                  file=sys.stderr)
        else:
            options = {"unpack": not a.no_unpack, "max_size": a.max_size, "signatures": not a.no_signatures,
                       "ml": [scorer.threshold, sorted(seen_files._file_sig(p) for p in
                                                       scorer.directory.glob("*"))] if scorer else None}
            try:
                scanner.seen = seen_files.SeenFiles(seen_files.fingerprint(engine, lists, options))
            except Exception as e:  # noqa: BLE001 - a broken cache must never stop a scan
                print(f"warning: --skip-unchanged unavailable ({e}); scanning everything", file=sys.stderr)
    paths, missing = [], 0
    for target in a.paths:
        if not target.exists():
            if os.path.normcase(str(target)) in a.process_files:
                continue        # the program ended since the process list was read
            _say(f"error: {target} does not exist", sys.stderr)
            missing += 1
        else:
            paths.append(target)

    out = sys.stdout
    if a.output:
        try:
            out = open(a.output, "w", encoding="utf-8", errors="backslashreplace")
        except OSError as e:
            print(f"error: cannot write {a.output}: {e.strerror or e}", file=sys.stderr)
            return 3
    try:
        if a.watch:
            return _watch(a, scanner, paths, out)
        return _scan_and_report(a, scanner, paths, missing, out)
    finally:
        if out is not sys.stdout:
            out.close()
            remember_report(a.output)    # it quotes findings, so later scans would flag it


def _scan_and_report(a, scanner: Scanner, paths: list, missing: int, out) -> int:
    color = out.isatty() and not a.no_color
    reports = []
    partial = 0
    counts = {"clean": 0, "suspicious": 0, "malicious": 0, "skipped": 0, "error": missing}
    skipped_why: Counter = Counter()
    signed_quiet = 0            # validly signed programs not flagged only because of their signature
    unreadable: list = []       # folders that could not be opened, so their files went unscanned
    crashed: list = []          # files that crashed a scan worker, so they went unscanned
    own: list = []              # skipped as ZScan's own files: listed, so nothing hides there unseen
    cloud: Counter = Counter()  # cloud-only files per folder
    stopped = None              # why the scan ended early, if it did
    to_quarantine: list = []    # (path, sha256, findings) of malicious files, for --quarantine
    jobs = (os.cpu_count() or 1) if a.jobs == 0 else max(1, a.jobs)
    if len(paths) == 1 and paths[0].is_file():
        jobs = 1    # starting workers for a single file only slows it down
    # Don't scan the report while writing it.
    report_path = os.path.normcase(os.path.abspath(a.output)) if a.output else None

    def note_unreadable(e: OSError) -> None:
        unreadable.append(f"{e.filename}: {e.strerror or e}")

    seen = getattr(scanner, "seen", None)
    keys: dict = {}             # path -> metadata before its scan, for --skip-unchanged
    proc_files = getattr(a, "process_files", None) or {}    # running programs' files -> (verdict, signature)

    def all_files():
        for target in paths:
            for p in scanner.iter_paths(target, on_error=note_unreadable):
                if report_path is None or os.path.normcase(os.path.abspath(p)) != report_path:
                    if seen is not None and not str(p).startswith("/proc/"):
                        unchanged, key = seen.check(p)
                        if unchanged:
                            continue
                        keys[str(p)] = key
                    yield p

    started = last = time.monotonic()
    try:
        for rep in scanner.scan_many(all_files(), jobs):
            if seen is not None:
                seen.record(rep.path, keys.pop(rep.path, None), rep)
            counts[rep.verdict] += 1
            if proc_files and os.path.normcase(rep.path) in proc_files:
                proc_files[os.path.normcase(rep.path)] = (rep.verdict, (rep.signature or {}).get("status", ""))
            if a.quarantine and rep.verdict == "malicious" and not rep.skipped and rep.hashes.get("sha256"):
                to_quarantine.append((rep.path, rep.hashes["sha256"],
                                      [f for n in rep.iter_tree() for f in n.findings
                                       if f.severity >= 4 and not f.not_counted]))
            partial += rep.partly_scanned
            if rep.verdict == "clean" and rep.verdict_if_all_counted != "clean":
                signed_quiet += 1
            if rep.skipped:
                skipped_why[rep.skipped] += 1
            if rep.error == CRASHED:
                crashed.append(rep.path)
            elif rep.skipped == OWN_FILE:
                own.append(rep.path)
            elif rep.skipped == CLOUD_ONLY:
                cloud[_top_folder(rep.path)] += 1
            if a.progress and time.monotonic() - last >= PROGRESS_EVERY:
                last = time.monotonic()
                _say(f"progress: {sum(counts.values()):,} files in {_minutes(last - started)} "
                     f"({counts['malicious']} malicious, {counts['suspicious']} suspicious, "
                     f"{counts['error']} unreadable); now at {rep.path}", sys.stderr)
            if a.format == "json":
                reports.append(rep)
                continue
            if a.json:      # sarif, html: keep only what the report will list
                if report_formats.worth_listing(rep):
                    reports.append(rep)
                continue
            for node in rep.iter_tree():
                if node is not rep and node.verdict == "clean" and not a.verbose and not node.unscanned:
                    continue  # clean archive members stay quiet
                if a.quiet and node.verdict in ("clean", "skipped") and not node.unscanned:
                    continue
                print(render_text(node, a.verbose, color), file=out)
    except WorkerCrashed as e:
        # Still write the summary: everything before this point was scanned properly.
        stopped = f"the scan stopped early: {e}"
        print(f"error: {stopped}", file=sys.stderr)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        if seen is not None:
            seen.close()        # keep what was learnt so far
        return 130

    moved = _quarantine_files(to_quarantine) if a.quarantine else []
    procs = _process_results(a)
    given = [str(p) for p in getattr(a, "given", paths)]
    scanned = ", ".join(given + (["auto-start entries"] if getattr(a, "autoruns", False) else [])
                        + (["running programs"] if getattr(a, "processes", False) else []))

    unchanged = seen.hits if seen is not None else 0
    if seen is not None:
        seen.close()
    if scanner.online:
        scanner.online.save_cache()
        for w in scanner.online.warnings:
            _say(f"warning: {w}", sys.stderr)

    if a.json:
        summary = dict(counts, partly_scanned=partial, skipped_reasons=dict(skipped_why),
                       signed_not_flagged=signed_quiet,
                       unreadable_folders=len(unreadable), crashed=len(crashed), stopped_early=stopped,
                       excluded=len(scanner.excluded), unchanged_not_read=unchanged,
                       community_rules_age_days=getattr(a, "rules_age", None))
        extra = {"autoruns": [dict(where=e.where, command=e.command, program=e.program,
                                   findings=[asdict(f) for f in e.findings()]) for e in a.autorun_entries],
                 "processes": [dict(pid=p.pid, name=p.name, exe=p.exe, deleted=p.deleted, memfd=p.memfd,
                                    libraries=len(p.modules), error=p.error, libraries_error=p.modules_error,
                                    findings=[asdict(f) for f in fs],
                                    flagged_files=[dict(kind=k, path=f, verdict=v) for k, f, v in flagged])
                               for p, fs, flagged in procs],
                 "unreadable_folders": unreadable, "crashed_files": crashed, "own_files": own,
                 "cloud_only_folders": dict(cloud.most_common()), "system_folders": scanner.system_folders,
                 "excluded": scanner.excluded,
                 "quarantine": [dict(path=r.path, moved=r.moved, detail=r.detail) for r in moved]}
        if a.format == "sarif":
            report_formats.write_sarif(reports, summary, out)
        elif a.format == "html":
            report_formats.write_html(reports, summary, extra, scanned, _minutes(time.monotonic() - started), out)
        else:
            json.dump(dict({"summary": summary, "files": [to_dict(r) for r in reports]}, **extra), out, indent=2)
            print(file=out)
        if out is not sys.stdout:
            print(f"{a.format} report written to {a.output}: " + ", ".join(f"{v} {k}" for k, v in counts.items()),
                  file=sys.stderr)
    else:
        if unreadable:
            print(f"\nFolders that could not be opened ({len(unreadable)}), so the files in them were not scanned:",
                  file=out)
            for line in unreadable[:20]:
                _say(f"    {line}", out)
            if len(unreadable) > 20:
                print(f"    ... and {len(unreadable) - 20} more", file=out)
        if crashed:
            # Usually a bug in a native library (YARA, a decompressor) hit by an odd file.
            print(f"\nFiles that crashed a scan worker ({len(crashed)}), so they were not scanned:", file=out)
            for path in crashed:
                _say(f"    {path}", out)
        if own:
            print(f"\nSkipped as ZScan's own files ({len(own)}), recognised by exact content:", file=out)
            for path in own[:20]:
                _say(f"    {path}", out)
            if len(own) > 20:
                print(f"    ... and {len(own) - 20} more", file=out)
        if cloud:
            print("\nCloud-only files (not downloaded, so not scanned), by folder:", file=out)
            for folder, n in cloud.most_common(10):
                _say(f"    {folder} ({n:,})", out)
            if len(cloud) > 10:
                print(f"    ... and {len(cloud) - 10} more folders", file=out)
        if a.autoruns:
            risky = [(e, e.findings()) for e in a.autorun_entries]
            risky = [(e, fs) for e, fs in risky if fs]
            print(f"\nStarts automatically: {len(a.autorun_entries)} entries; their files are scanned above"
                  + (f"; {len(risky)} with a risky command line:" if risky else "; none with a risky command line"),
                  file=out)
            for e, fs in [(e, e.findings()) for e in a.autorun_entries] if a.verbose else risky:
                _say(f"    {e.where}", out)
                _say(f"        {e.command[:300]}", out)
                for f in fs:
                    _say(f"        [{SEV_LABEL[f.severity]:4}] {f.title}", out)
        if getattr(a, "processes", False):
            _print_processes(a, procs, out)
        if moved:
            done = [r for r in moved if r.moved]
            print(f"\nQuarantine: {len(done)} of {len(moved)} malicious file(s) moved to {quarantine_mod.folder()}"
                  " (zscan --restore ID puts one back):", file=out)
            for r in moved:
                _say(f"    {'moved' if r.moved else 'NOT moved'}: {r.path}  [{r.detail}]", out)
        if scanner.excluded:
            print(f"\nLeft out by --exclude ({len(scanner.excluded)}; folders end with {os.sep}):", file=out)
            for path in scanner.excluded[:20]:
                _say(f"    {path}", out)
            if len(scanner.excluded) > 20:
                print(f"    ... and {len(scanner.excluded) - 20} more", file=out)
        if scanner.system_folders:
            print("\nLeft out as Linux system folders with no stored files (kernel views such as /proc):", file=out)
            _say("    " + ", ".join(scanner.system_folders), out)
        if stopped:
            print(f"\nNOTE: {stopped}. Files after the last one listed were not scanned.", file=out)
        total = sum(counts.values())
        line = (f"Scanned {total} file(s) in {_minutes(time.monotonic() - started)}: "
                + ", ".join(f"{v} {k}" for k, v in counts.items())
                + (f"; {partial} not fully scanned" if partial else "")
                + ("; skipped: " + ", ".join(f"{n} {why}" for why, n in skipped_why.most_common())
                   if skipped_why else "")
                + (f"; {signed_quiet} validly signed program(s) with only general warning signs "
                   "not flagged" if signed_quiet else "")
                + (f"; {unchanged:,} unchanged since an earlier clean scan, not read again"
                   if unchanged else "")
                + (f"; {len(scanner.excluded)} left out by --exclude" if scanner.excluded else "")
                + (f"; {len(unreadable)} folder(s) could not be opened" if unreadable else "")
                + (f"; {len(crashed)} file(s) crashed a scan worker" if crashed else "")
                + ("; STOPPED EARLY" if stopped else ""))
        print("\n" + line, file=out)
        if out is not sys.stdout:
            print(line + f"\nreport written to {a.output}", file=sys.stderr)

    # Exit codes: 0 clean, 1 suspicious, 2 malicious found, 3 errors only,
    # 4 the scan stopped early (what it reported is only part of the files)
    if stopped:
        return 4
    if counts["malicious"]:
        return 2
    if counts["suspicious"] or any(e.findings() for e in getattr(a, "autorun_entries", [])) \
            or any(f.severity >= 3 for _, fs, _ in procs for f in fs):
        return 1
    return 3 if counts["error"] or unreadable else 0


def _watch(a, scanner: Scanner, folders: list, out) -> int:
    """Scan files as they arrive in `folders`, until Ctrl-C. Text, or one JSON object per line."""
    color = out.isatty() and not a.no_color
    report_path = os.path.normcase(os.path.abspath(a.output)) if a.output else None

    def walk(folder):
        for p in scanner.iter_paths(folder):
            if report_path is None or os.path.normcase(os.path.abspath(p)) != report_path:
                yield p

    watcher = Watcher(folders, walk, scan_existing=a.scan_existing)
    print(f"watching {len(folders)} folder(s), looking every {a.interval:g} s"
          + ("; malicious files go to quarantine" if a.quarantine else "") + "; press Ctrl-C to stop",
          file=sys.stderr, flush=True)
    found = {"malicious": 0, "suspicious": 0}
    scanned = 0
    try:
        while True:
            for path in watcher.poll():
                rep = scanner.scan_file(path)
                scanned += 1
                if rep.verdict in found:
                    found[rep.verdict] += 1
                moved = None
                if a.quarantine and rep.verdict == "malicious" and not rep.skipped and rep.hashes.get("sha256"):
                    [moved] = _quarantine_files([(rep.path, rep.hashes["sha256"],
                                                  [f for n in rep.iter_tree() for f in n.findings
                                                   if f.severity >= 4 and not f.not_counted])]) or [None]
                if a.json:
                    extra = {"quarantine": dict(moved=moved.moved, detail=moved.detail)} if moved else {}
                    out.write(json.dumps(dict(to_dict(rep), scanned_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                                              **extra)) + "\n")
                else:
                    stamp = time.strftime("%H:%M:%S")
                    for node in rep.iter_tree():
                        if node is not rep and node.verdict == "clean" and not a.verbose and not node.unscanned:
                            continue
                        if a.quiet and node.verdict in ("clean", "skipped") and not node.unscanned:
                            continue
                        print(f"[{stamp}] " + render_text(node, a.verbose, color), file=out)
                    if moved:
                        _say(f"[{stamp}] quarantine: {'moved' if moved.moved else 'NOT moved'}: {rep.path}  "
                             f"[{moved.detail}]", out)
                out.flush()
            time.sleep(a.interval)
    except KeyboardInterrupt:
        print(f"\nstopped watching: {scanned} file(s) scanned, {found['malicious']} malicious, "
              f"{found['suspicious']} suspicious", file=sys.stderr)
    return 2 if found["malicious"] else 1 if found["suspicious"] else 0


def _process_results(a) -> list:
    """(process, its warning signs, its flagged files) for each running process, once scanned."""
    files = getattr(a, "process_files", None) or {}
    out = []
    for p in getattr(a, "procs", []):
        exe = p.exe_file()
        result = files.get(os.path.normcase(exe)) if exe else None
        flagged = []
        for kind, f in [("program", exe)] + [("library", m) for m in p.module_files()]:
            r = files.get(os.path.normcase(f)) if f else None
            if r and r[0] in ("malicious", "suspicious"):
                flagged.append((kind, f, r[0]))
        out.append((p, p.findings(signed=bool(result) and result[1] == SIGNED_OK), flagged))
    return out


def _print_processes(a, results: list, out) -> None:
    exes = {os.path.normcase(p.exe_file()) for p, _, _ in results if p.exe_file()} & set(a.process_files)
    unread = sum(1 for p, _, _ in results if p.error)
    warn = [(p, fs, fl) for p, fs, fl in results if fl or any(f.severity >= 2 for f in fs)]
    if os.name == "nt":
        who = "protected or other users' processes; run as administrator to include them"
    elif os.geteuid() == 0:
        who = "the system did not allow it"
    else:
        who = "other users' processes; run as root to include them"
    print(f"\nRunning now: {len(results)} processes; {len(exes)} program files and "
          f"{len(a.process_files) - len(exes)} libraries scanned above"
          + (f"; {unread} could not be read ({who})" if unread else "")
          + (f"; {len(warn)} with warning signs:" if warn else "; none with warning signs"), file=out)
    for p, fs, fl in (results if a.verbose else warn):
        _say(f"    {p.pid:>7}  {p.exe or p.name}" + (f"  ({p.error})" if p.error else ""), out)
        for f in fs:
            if f.severity > 1 or a.verbose:
                detail = f"  ({f.detail})" if f.detail and f.detail != p.exe else ""
                _say(f"        [{SEV_LABEL[f.severity]:4}] {f.title}{detail}", out)
        for kind, f, verdict in fl:
            _say(f"        {kind} found {verdict.upper()}: {f}", out)


def _quarantine_files(items: list) -> list:
    out = []
    for path, sha256, findings in items:
        if path.startswith("/proc/"):
            out.append(quarantine_mod.Result(path, False, "a running program whose file is gone or out of reach: "
                                             "nothing to move (stop the program yourself if you are sure)"))
        elif os.path.isfile(path):
            out.append(quarantine_mod.quarantine(path, sha256, findings))
    return out


def _keys_command(a) -> int:
    paths = [str(p) for p in a.paths] or cryptokeys.default_paths()
    keys, read = cryptokeys.audit(paths, every_file=bool(a.paths))
    out = open(a.output, "w", encoding="utf-8") if a.output else sys.stdout
    try:
        if a.json:
            json.dump({"paths": paths, "files_read": read,
                       "keys": [dict(where=k.where, kind=k.kind, algorithm=k.alg, bits=k.bits, curve=k.curve,
                                     findings=[asdict(f) for f in k.problems]) for k in keys]}, out, indent=2)
            print(file=out)
        else:
            weak = sorted((k for k in keys if k.worst() >= 3), key=lambda k: (-k.worst(), k.where))
            _say(f"Crypto keys in {', '.join(paths) or '(no default key folders found)'}: {len(keys)} keys and "
                 f"certificates in {read} files; {sum(k.worst() >= 4 for k in keys)} broken or far too short, "
                 f"{sum(k.worst() == 3 for k in keys)} weak", out)
            for k in sorted(keys, key=lambda k: (-k.worst(), k.where)) if a.verbose else weak:
                _say(f"    {k.where}", out)
                _say(f"        {k.kind}, {k.label}", out)
                for f in k.problems:
                    if f.severity > 1 or a.verbose:
                        _say(f"        [{SEV_LABEL[f.severity]:4}] {f.title}" + (f" ({f.detail})" if f.detail
                             and f.severity > 1 else ""), out)
            pq = sum(any(f.severity == 1 for f in k.problems) for k in keys)
            if pq:
                print(f"\nNot quantum-safe: {pq} of {len(keys)} keys (RSA, DSA, elliptic curve). A large quantum "
                      "computer could break them; nothing needs to change today, but plan for ML-KEM / ML-DSA. "
                      "See the README.", file=out)
    finally:
        if out is not sys.stdout:
            out.close()
            print(f"key report written to {a.output}", file=sys.stderr)
    worst = max((k.worst() for k in keys), default=0)
    return 2 if worst >= 4 else 1 if worst == 3 else 0


def _quarantine_command(a) -> int:
    try:
        if a.restore:
            _say(f"restored to {quarantine_mod.restore(a.restore, a.restore_to)}")
        elif a.quarantine_delete:
            _say(f"deleted for good: the quarantined copy of {quarantine_mod.delete(a.quarantine_delete)}")
        else:
            notes = quarantine_mod.entries()
            if a.json:
                json.dump(notes, sys.stdout, indent=2)
                print()
            elif not notes:
                print(f"quarantine is empty ({quarantine_mod.folder()})")
            for n in ([] if a.json else notes):
                _say(f"{n['id']}  {n['quarantined_at']}  {n['original_path']}")
                for f in n.get("findings", [])[:3]:
                    _say(f"    {f}")
    except (quarantine_mod.QuarantineError, OSError) as e:
        _say(f"error: {e}", sys.stderr)
        return 3
    return 0


def _top_folder(path: str, depth: int = 4) -> str:
    """The first few levels of a file's folder, e.g. C:\\Users\\name\\OneDrive."""
    parts = Path(path).parent.parts
    return str(Path(*parts[:depth])) if parts else path


def _minutes(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    h, m = divmod(m, 60)
    return f"{h}:{m:02d}:{s:02d}"


def _never_fail_on_odd_names() -> None:
    """A file name the console cannot show (say, Thai on an English Windows code page, or
    undecodable bytes on Linux) must not end a long scan: print such characters as escapes."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass


if __name__ == "__main__":
    sys.exit(main())
