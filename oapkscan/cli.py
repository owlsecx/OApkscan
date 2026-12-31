"""Menu and command line."""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Any, Dict, List, Optional

from .accepted import load_accepted
from .analysis import compare_results, print_signing, print_statistics
from .batch import SUPPORTED, analyse, app_files, scan_folder
from .common import DANGEROUS_PERMISSIONS, SECRET_PATTERNS
from .identity import __version__, __website__
from .interrupt import single_interrupt
from .report import FORMATS, export_report, print_report, verdict_text
from .risk import SEV_COLORS, SEVERITIES, VERDICT_COLORS
from .ui import C, banner, c, clear, colours_off, pause, print_header, section, show_help
from .util import plain, setup_logging
from .vt import print_vt_result, virustotal_lookup

_session: List[Dict[str, Any]] = []
_settings: Dict[str, str] = {"vt": os.environ.get("VT_API_KEY", "")}
_LETTERS = {"J": "json", "T": "txt", "H": "html", "C": "csv"}


def _fail(text: str) -> None:
    print(c(f"\n  [✘] {text}", C.RED))


def _ask(prompt: str) -> str:
    return input(c(f"  [»] {prompt}: ", C.CYAN)).strip().strip("'\"")


def _number(prompt: str, default: int, low: int, high: int) -> int:
    while True:
        raw = _ask(f"{prompt} (Enter = {default})") or str(default)
        if raw.isdigit() and low <= int(raw) <= high:
            return int(raw)
        _fail(f"A number from {low} to {high} is needed.")


def _offer_export(results: List[Dict[str, Any]]) -> None:
    choice = input(c("\n  [?] Export? [J]SON / [T]XT / [H]TML / [C]SV / [N]o: ", C.YELLOW)).strip().upper()
    if choice in _LETTERS:
        export_report(results, _LETTERS[choice])


def _choose(prompt: str) -> Optional[Dict[str, Any]]:
    for i, r in enumerate(_session, 1):
        print(f"  {c(f'[{i}]', C.CYAN)}  {r['file']}  {c(verdict_text(r), C.DIM)}")
    raw = _ask(prompt)
    if raw.isdigit() and 1 <= int(raw) <= len(_session):
        return _session[int(raw) - 1]
    _fail("No such result.")
    return None


def module_scan_file() -> None:
    print_header("App file scanner")
    path = _ask("File (" + " ".join(SUPPORTED) + ")")
    if not os.path.isfile(path) or not path.lower().endswith(SUPPORTED):
        _fail("No such app file.")
        return
    t0 = time.time()
    result = analyse(path)
    print(c(f"  [✔] {time.time() - t0:.1f} s", C.GREEN))
    _session.append(result)
    print_report(result)
    if _settings["vt"] and input(c("\n  [?] Ask VirusTotal for this SHA-256? [y/N]: ", C.YELLOW)).strip().lower() == "y":
        result["virustotal"] = virustotal_lookup(result["sha256"], _settings["vt"])
        print_vt_result(result["virustotal"])
    _offer_export([result])


def _progress(total: int):
    def done(i: int, r: Dict[str, Any]) -> None:
        print(f"  {str(i).rjust(len(str(total)))}/{total}  {c(r['verdict'].ljust(11), VERDICT_COLORS[r['verdict']])} {r['file']}", file=sys.stderr)
    return done


def module_batch_scan() -> None:
    print_header("Batch scanner")
    folder = _ask("Folder")
    if not os.path.isdir(folder):
        _fail("No such folder.")
        return
    files = app_files(folder)
    if not files:
        _fail("No app files in it.")
        return
    low = _number("Show from this score", 0, 0, 100)
    results = scan_folder(files, _number("Files at the same time", 4, 1, 64), [], _progress(len(files)))
    _session.extend(results)
    _table(results, low)
    _offer_export(results)


def _table(results: List[Dict[str, Any]], low: int) -> None:
    section(f"{len(results)} app(s)")
    hidden = 0
    for r in results:
        if r["risk_score"] is not None and r["risk_score"] < low:
            hidden += 1
            continue
        print(f"  {str('–' if r['risk_score'] is None else r['risk_score']).rjust(3)}  {c(r['verdict'].ljust(11), VERDICT_COLORS[r['verdict']])} {r['file']}" + (c(f"  {r['error']}", C.DIM) if r["error"] else ""))
    if hidden:
        print(c(f"  {hidden} below {low} not shown", C.DIM))


def module_permissions() -> None:
    print_header("Tracked Android permissions")
    for perm, (sev, what) in sorted(DANGEROUS_PERMISSIONS.items(), key=lambda x: SEVERITIES.index(x[1][0])):
        print(f"  {c(sev.ljust(9), SEV_COLORS[sev])} {perm.rsplit('.', 1)[-1].ljust(34)} {c(what, C.DIM)}")


def module_secrets_ref() -> None:
    print_header("Secrets that are looked for")
    for _rx, label, sev in sorted(SECRET_PATTERNS, key=lambda x: SEVERITIES.index(x[2])):
        print(f"  {c(sev.ljust(9), SEV_COLORS[sev])} {label}")


def module_compare() -> None:
    print_header("Compare two results")
    if len(_session) < 2:
        _fail("Scan at least two apps first.")
        return
    first = _choose("First")
    second = _choose("Second") if first else None
    if first and second:
        compare_results(first, second)


def module_cert_heatmap() -> None:
    print_header("Signature and permissions")
    if not _session:
        _fail("Scan an app first.")
        return
    r = _choose("Result")
    if r:
        print_signing(r)


def module_vt_key() -> None:
    _settings["vt"] = _ask("VirusTotal API key (only for this session, Enter = none)")


def module_export() -> None:
    if _session:
        _offer_export(_session)
    else:
        _fail("No results in this session.")


MENU = (
    ("1", "Scan APK / IPA", "one app file", module_scan_file), ("2", "Batch Scan", "a folder", module_batch_scan),
    ("3", "Permission Ref", "tracked permissions", module_permissions), ("4", "Secret Patterns", "keys that are looked for", module_secrets_ref),
    ("5", "Statistics", "of this session", lambda: print_statistics(_session)), ("6", "Compare", "two results", module_compare),
    ("7", "Certs / Heatmap", "signature and permissions", module_cert_heatmap), ("E", "Export Session", "JSON, TXT, HTML, CSV", module_export),
    ("V", "VirusTotal Key", "ask about the SHA-256 of a file", module_vt_key), ("H", "Help", "what is checked and what the score means", show_help),
    ("0", "Exit", "", None),
)


def main_menu() -> None:
    while True:
        clear()
        banner()
        print(c(f"  {len(_session)} result(s) in this session\n", C.DIM))
        for key, name, what, _ in MENU:
            print(f"  {c(f'[{key}]', C.GREEN)}  {c(name.ljust(17), C.WHITE)} {c('— ' + what if what else '', C.DIM)}")
        choice = input(c("\n  [»] Select option: ", C.CYAN)).strip().upper()
        entry = next((m for m in MENU if m[0] == choice), None)
        if entry is None:
            _fail("No such option.")
            time.sleep(0.6)
            continue
        if entry[3] is None:
            print(c(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        try:
            entry[3]()
        except KeyboardInterrupt:
            print(c("\n  [!] Interrupted.", C.YELLOW))
        except OSError as e:
            _fail(plain(e))
        pause()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OApkscan", description=f"OApkscan {__version__} — static analysis of Android and iOS apps — {__website__}. Without options the menu starts.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="exit code: 0 fine, 3 SUSPICIOUS or worse, 1 failed or not judged, 2 wrong option\n\n"
               "examples:\n  OApkscan -f app.apk -o report.html\n  OApkscan -d ./apks --threads 8 --min-score 35 -o all.json\n  OApkscan -f app.apk --vt")
    what = p.add_mutually_exclusive_group()
    what.add_argument("-f", "--file", help="analyse one app (" + " ".join(SUPPORTED) + ")")
    what.add_argument("-d", "--dir", help="analyse every app below a folder")
    p.add_argument("-o", "--output", help="write a report to this file")
    p.add_argument("--format", choices=list(FORMATS), help="format of the report (default: by the name of -o, else json)")
    p.add_argument("--min-score", type=int, default=0, help="with -d: show only apps from this score; the report holds all")
    p.add_argument("--threads", type=int, default=4, help="with -d: files at the same time (default: 4)")
    p.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    p.add_argument("--vt", action="store_true", help="ask VirusTotal about the SHA-256 (needs VT_API_KEY)")
    p.add_argument("--no-color", action="store_true", help="no colours")
    p.add_argument("--log-level", choices=["debug", "info", "warning", "error"], default="warning", help="default: warning")
    p.add_argument("--log-file", help="write the log to this file as well")
    p.add_argument("--version", action="version", version=f"OApkscan {__version__}")
    return p


def run(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.file or args.dir):
        if args.output or args.format or args.vt or args.accept:
            parser.error("give -f FILE or -d FOLDER")
        main_menu()
        return 0
    if args.no_color:
        colours_off()
    if args.threads < 1 or not 0 <= args.min_score <= 100:
        parser.error("--threads must be at least 1 and --min-score between 0 and 100")
    if args.vt and not (args.file and _settings["vt"]):
        parser.error("--vt belongs to -f and needs the environment variable VT_API_KEY")
    try:
        accepted = load_accepted(args.accept) if args.accept else []
    except ValueError as e:
        parser.error(str(e))
    setup_logging(args.log_level, args.log_file)
    if args.file:
        if not os.path.isfile(args.file) or not args.file.lower().endswith(SUPPORTED):
            print(f"[✘] no such app file: {plain(args.file)} ({' '.join(SUPPORTED)})", file=sys.stderr)
            return 1
        results = [analyse(args.file, accepted)]
        print_report(results[0])
        if args.vt:
            results[0]["virustotal"] = virustotal_lookup(results[0]["sha256"], _settings["vt"])
            print_vt_result(results[0]["virustotal"])
    else:
        files = app_files(args.dir) if os.path.isdir(args.dir) else []
        if not files:
            print(f"[✘] no app files below {plain(args.dir)}", file=sys.stderr)
            return 1
        results = scan_folder(files, args.threads, accepted, _progress(len(files)))
        _table(results, args.min_score)
        if len(results) > 1:
            print_statistics(results)
    if args.output or args.format:
        by_name = (args.output or "").rsplit(".", 1)[-1].lower()
        export_report(results, args.format or (by_name if by_name in FORMATS else "json"), args.output or "")
    if any((r["risk_score"] or 0) >= 35 for r in results):
        return 3
    return 1 if any(r["risk_score"] is None for r in results) else 0


def main() -> None:
    single_interrupt()
    try:
        code = run()
    except EOFError:
        print()
        code = 0
    except KeyboardInterrupt:
        print(c(f"\n\n  [!] Stopped. — {__website__}\n", C.YELLOW), file=sys.stderr)
        code = 130
    except BrokenPipeError:                     # "OApkscan -f FILE | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        code = 1
    except OSError as e:
        print(f"[✘] {plain(e)}", file=sys.stderr)
        code = 1
    sys.exit(code)
