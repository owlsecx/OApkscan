from .common import *  # noqa: F401,F403
from .analysis import build_permission_heatmap, compare_results, detect_signing_scheme, extract_cert_fingerprints, print_statistics
from .apk import APKAnalyser
from .batch import BatchScanner
from .ipa import IPAAnalyser
from .models import AppFile
from .report import export_report, print_report
from .risk import RiskScore
from .ui import C, _supports_color, banner, c, clear, pause, print_header, section, show_help
from .util import _truncate, setup_logging
from .vt import print_vt_result, virustotal_lookup
from . import state




# ═══════════════════════════════════════════════════════════════════════════
#   MODULE FUNCTIONS  (interactive menu handlers)
# ═══════════════════════════════════════════════════════════════════════════

_apk_analyser   = APKAnalyser()


_ipa_analyser   = IPAAnalyser()


_batch_scanner  = BatchScanner()




def module_cert_heatmap():
    """Interactive: show cert fingerprints + permission heatmap for a scanned APK."""
    print_header("Cert Fingerprints & Permission Heatmap")
    if not _session_results:
        print(c("\n  [!] Scan an APK first (option 1), then re-open this module.", C.YELLOW))
        return
    print("\n  Session results:")
    for i, r in enumerate(_session_results):
        print(f"  {c(f'[{i}]', C.CYAN)}  {c(r.get('file','?'), C.WHITE)}  "
              f"score={r.get('risk_score',0)}")
    try:
        idx = int(input(c("\n  [»] Index: ", C.CYAN)).strip())
        result = _session_results[idx]
    except (ValueError, IndexError, EOFError, KeyboardInterrupt):
        print(c("  [✘] Invalid selection.", C.RED)); return

    path = result.get("path") or ""
    if not path or not os.path.isfile(path):
        # Fall back to stored heatmap if path gone
        hm = result.get("permission_heatmap")
        certs = result.get("cert_fingerprints", [])
    else:
        app = AppFile(path)
        if app.open():
            with app:
                certs = extract_cert_fingerprints(app)
                scheme = detect_signing_scheme(app)
            result["cert_fingerprints"] = certs
            result["signing_scheme"] = scheme
        else:
            certs = result.get("cert_fingerprints", [])
            scheme = result.get("signing_scheme", {})
        hm = build_permission_heatmap(result.get("permissions", []))
        result["permission_heatmap"] = hm

    section("Signing Scheme")
    scheme = result.get("signing_scheme", {})
    for k, v in scheme.items():
        print(f"  {c('│', C.YELLOW)}  {c(k, C.CYAN)}: {c(str(v), C.GREEN if v else C.RED)}")

    section("Certificate Fingerprints")
    if not certs:
        print(f"  {c('│', C.YELLOW)}  {c('No META-INF certificates found', C.DIM)}")
    for cert in certs:
        print(f"  {c('│', C.YELLOW)}  {c(cert.get('file',''), C.WHITE)}")
        print(f"  {c('│', C.YELLOW)}    SHA1   {c(cert.get('sha1',''), C.DIM)}")
        print(f"  {c('│', C.YELLOW)}    SHA256 {c(cert.get('sha256',''), C.DIM)}")

    hm = result.get("permission_heatmap") or build_permission_heatmap(result.get("permissions", []))
    section("Permission Heatmap")
    counts = hm.get("counts", {})
    for sev in ("critical", "high", "medium", "low", "other"):
        clr = RiskScore.SEV_COLORS.get(sev, C.WHITE)
        n = counts.get(sev, 0)
        bar = "█" * min(n, 40)
        label = f"{sev.upper():<10}"
        print(f"  {c('│', C.YELLOW)}  {c(label, clr)} {c(str(n), C.WHITE)}  {c(bar, clr)}")
    if hm.get("stalkerware_combo"):
        print(f"  {c('│', C.YELLOW)}  {c('[⚠] Stalkerware permission combo detected', C.RED + C.BOLD)}")




def module_scan_file():
    print_header("App File Scanner — APK / IPA Static Analysis")
    path = input(c("\n  [»] File path (.apk / .ipa / .aab / .xapk): ",
                   C.CYAN)).strip().strip('"').strip("'")
    if not os.path.isfile(path):
        print(c(f"\n  [✘] File not found: {path}", C.RED)); return

    ext = Path(path).suffix.lower()
    print(c(f"\n  [*] Analysing {Path(path).name} …", C.DIM))
    t0 = time.time()

    if ext in (".apk", ".xapk", ".aab"):
        result = _apk_analyser.analyse(path)
    elif ext == ".ipa":
        result = _ipa_analyser.analyse(path)
    else:
        print(c("  [✘] Unsupported format. Use .apk / .ipa / .aab / .xapk", C.RED))
        return

    elapsed = time.time() - t0
    print(c(f"  [✔] Analysis complete in {elapsed:.2f}s\n", C.GREEN))

    _session_results.append(result)
    print_report(result)

    # Optional VT lookup
    if state._vt_api_key:
        vt_go = input(c("\n  [?] VirusTotal hash lookup? [Y/N]: ",
                        C.YELLOW)).strip().upper()
        if vt_go == "Y":
            vt = virustotal_lookup(result.get("sha256", ""), state._vt_api_key)
            print_vt_result(vt)
            result["virustotal"] = vt

    print()
    choice = input(c("  [?] Export report? [J]SON / [T]XT / [H]TML / [C]SV / [N]o: ",
                     C.YELLOW)).strip().upper()
    if choice in ("J", "T", "H", "C"):
        export_report([result], choice)




def module_batch_scan():
    print_header("Batch Scanner — Multi-threaded Directory Scan")
    path = input(c("\n  [»] Directory path: ", C.CYAN)).strip().strip('"').strip("'")
    if not os.path.isdir(path):
        print(c(f"  [✘] Not a directory: {path}", C.RED)); return

    min_raw = input(c("  [»] Min risk score to display (Enter = 0): ",
                      C.CYAN)).strip()
    min_score = int(min_raw) if min_raw.isdigit() else 0

    thr_raw = input(c("  [»] Parallel threads (Enter = 4): ", C.CYAN)).strip()
    threads = int(thr_raw) if thr_raw.isdigit() else 4

    t0      = time.time()
    results = _batch_scanner.scan_directory(path, min_score, threads)
    elapsed = time.time() - t0
    _session_results.extend(results)

    section(f"Batch Results — {len(results)} app(s) above score {min_score} "
            f"({elapsed:.1f}s)")
    print(f"  {c('SCORE', C.DIM):<14} {c('VERDICT', C.DIM):<16} {c('FILE', C.DIM)}")
    print(c("  " + "─" * 72, C.DIM))
    for r in results:
        sc  = r.get("risk_score", 0)
        clr = (C.RED + C.BOLD if sc >= 80 else C.RED if sc >= 60
               else C.YELLOW if sc >= 35 else C.GREEN)
        bar = "█" * int(sc / 10) + "░" * (10 - int(sc / 10))
        print(f"  {c(bar, clr)}  {c(r.get('verdict','?'), clr):<14}  "
              f"{c(_truncate(r.get('file','?'), 48), C.WHITE)}")

    if results:
        print()
        ch = input(c("  [?] Export all? [J]SON / [T]XT / [H]TML / [C]SV / [N]o: ",
                     C.YELLOW)).strip().upper()
        if ch in ("J", "T", "H", "C"):
            export_report(results, ch)




def module_permissions():
    print_header("Permission Reference — Android Dangerous Permissions")
    section("All Tracked Dangerous Permissions")
    print(f"  {c('SEV', C.DIM):<12} {c('PERMISSION', C.DIM):<50} {c('DESCRIPTION', C.DIM)}")
    print(c("  " + "─" * 90, C.DIM))
    sort_key = {"critical":0,"high":1,"medium":2,"low":3}
    for perm, (sev, desc) in sorted(DANGEROUS_PERMISSIONS.items(),
                                     key=lambda x: sort_key.get(x[1][0], 4)):
        clr   = (C.RED + C.BOLD if sev == "critical" else
                 C.RED if sev == "high" else C.YELLOW)
        short = perm.replace("android.permission.", "")
        print(f"  {c(sev.upper()[:3], clr):<22} "
              f"{c(short, C.WHITE):<48} {c(desc, C.DIM)}")




def module_secrets_ref():
    print_header("Secret Patterns Reference — All Detected Key & Secret Types")
    section("Pattern Library")
    print(f"  {c('SEV', C.DIM):<12} {c('PATTERN TYPE', C.DIM)}")
    print(c("  " + "─" * 60, C.DIM))
    for _pat, label, sev in SECRET_PATTERNS:
        clr = (C.RED + C.BOLD if sev == "critical"
               else C.RED if sev == "high" else C.YELLOW)
        print(f"  {c(sev.upper()[:3], clr):<22} {c(label, C.WHITE)}")




def module_statistics():
    print_statistics(_session_results)




def module_compare():
    print_header("Compare — Diff Two Scan Results")
    if len(_session_results) < 2:
        print(c("\n  [!] Need at least 2 scanned results in session.", C.YELLOW))
        return

    print("\n  Available results in session:")
    for i, r in enumerate(_session_results):
        sc  = r.get("risk_score", 0)
        clr = (C.RED + C.BOLD if sc >= 80 else C.RED if sc >= 60
               else C.YELLOW if sc >= 35 else C.GREEN)
        print(f"  {c(f'[{i}]', C.CYAN)}  {c(r.get('file','?'), C.WHITE)}"
              f"  {c(str(sc) + '/100', clr)}")

    try:
        a = int(input(c("\n  [»] Index of first result: ", C.CYAN)).strip())
        b = int(input(c("  [»] Index of second result: ", C.CYAN)).strip())
        if 0 <= a < len(_session_results) and 0 <= b < len(_session_results):
            compare_results(_session_results[a], _session_results[b])
        else:
            print(c("  [✘] Invalid index.", C.RED))
    except (ValueError, IndexError):
        print(c("  [✘] Invalid input.", C.RED))




# ═══════════════════════════════════════════════════════════════════════════
#   MAIN INTERACTIVE MENU
# ═══════════════════════════════════════════════════════════════════════════

def main_menu():

    while True:
        clear()
        banner()

        items = [
            ("1", "Scan APK / IPA  ",  "Full static analysis of a single app file",    C.GREEN),
            ("2", "Batch Scan      ",  "Multi-threaded directory scan",                 C.GREEN),
            ("3", "Permission Ref  ",  "Browse all tracked dangerous permissions",      C.CYAN),
            ("4", "Secret Patterns ",  "Browse all detected secret & key patterns",     C.CYAN),
            ("5", "Statistics      ",  f"Session dashboard ({len(_session_results)} results)", C.CYAN),
            ("6", "Compare         ",  "Diff two session scan results",                 C.CYAN),
            ("7", "Certs / Heatmap ",  "Signing fingerprints + permission risk heatmap", C.ORANGE),
        ]
        for num, name, desc, clr in items:
            print(f"  {c(f'[{num}]', clr):<10} {c(name, C.WHITE)} {c('— ' + desc, C.DIM)}")

        print()
        print(c("  [H]", C.YELLOW) + "  " + c("Help             ", C.WHITE) +
              c("— Usage & detection reference", C.DIM))
        print(c("  [E]", C.YELLOW) + "  " + c("Export Session   ", C.WHITE) +
              c(f"— {len(_session_results)} result(s) · [J]SON/[T]XT/[H]TML/[C]SV", C.DIM))
        if not state._vt_api_key:
            print(c("  [V]", C.GRAY) + "  " + c("Set VT API Key   ", C.WHITE) +
                  c("— Enable VirusTotal hash lookups", C.DIM))
        print(c("  [0]", C.RED) + "  " + c("Exit", C.WHITE))
        print()
        print(c("─" * 72, C.CYAN))

        choice = input(c("\n  [»] Select option: ", C.CYAN)).strip().upper()

        if choice == "0":
            print(c(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        elif choice == "1":
            module_scan_file(); pause()
        elif choice == "2":
            module_batch_scan(); pause()
        elif choice == "3":
            module_permissions(); pause()
        elif choice == "4":
            module_secrets_ref(); pause()
        elif choice == "5":
            module_statistics(); pause()
        elif choice == "6":
            module_compare(); pause()
        elif choice == "7":
            module_cert_heatmap(); pause()
        elif choice == "V":
            state._vt_api_key = input(c(
                "  [»] VirusTotal API key (or Enter to skip): ", C.CYAN)).strip()
            if state._vt_api_key:
                print(c("  [✔] API key set.", C.GREEN))
            pause()
        elif choice == "E":
            if _session_results:
                ch = input(c(
                    "  [?] Export format [J]SON/[T]XT/[H]TML/[C]SV: ",
                    C.YELLOW)).strip().upper()
                if ch in ("J", "T", "H", "C"):
                    export_report(_session_results, ch)
                else:
                    print(c("  [!] Cancelled.", C.DIM))
            else:
                print(c("  [!] No results in session yet.", C.YELLOW))
            pause()
        else:
            print(c("  [✘] Invalid option. Type H for help.", C.RED))
            time.sleep(0.8)




# ═══════════════════════════════════════════════════════════════════════════
#   CLI ARGUMENT PARSER
# ═══════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="oapkscan",
        description=f"OAPKSCAN v{__version__} — APK/IPA Static Analysis Engine — {__website__}",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=(
            "Examples:\n"
            "  oapkscan -f app.apk\n"
            "  oapkscan -f app.apk -o report.html --format html\n"
            "  oapkscan -d /path/to/apks --threads 8 --min-score 35\n"
            "  oapkscan -f app.apk --vt\n"
        )
    )
    p.add_argument("-f", "--file",       help="Analyse a single APK/IPA/AAB file")
    p.add_argument("-d", "--dir",        help="Batch scan a directory of app files")
    p.add_argument("-o", "--output",     help="Output file path for report")
    p.add_argument("--format",           choices=["json","txt","html","csv"],
                                         default="json",
                                         help="Export format (default: json)")
    p.add_argument("--min-score",        type=int, default=0,
                                         help="Batch: only show apps >= min score")
    p.add_argument("--threads",          type=int, default=4,
                                         help="Batch: parallel threads (default: 4)")
    p.add_argument("--vt",               action="store_true",
                                         help="VirusTotal hash lookup (requires VT_API_KEY env var)")
    p.add_argument("--no-color",         action="store_true",
                                         help="Disable ANSI colour output")
    p.add_argument("--log-level",        choices=["debug","info","warning","error"],
                                         default="warning",
                                         help="Logging verbosity (default: warning)")
    p.add_argument("--log-file",         help="Write logs to file")
    p.add_argument("--version",          action="version",
                                         version=f"OAPKSCAN v{__version__}")
    return p




# ═══════════════════════════════════════════════════════════════════════════
#   ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

def main():
    args = build_parser().parse_args()

    setup_logging(args.log_level,
                  args.log_file if hasattr(args, "log_file") else None)

    if args.no_color or not _supports_color():
        C.disable()

    if args.file:
        # Single file CLI mode
        path = args.file
        if not os.path.isfile(path):
            print(c(f"[✘] File not found: {path}", C.RED), file=sys.stderr)
            sys.exit(1)

        ext = Path(path).suffix.lower()
        if ext in (".apk", ".xapk", ".aab"):
            result = _apk_analyser.analyse(path)
        elif ext == ".ipa":
            result = _ipa_analyser.analyse(path)
        else:
            print(c(f"[✘] Unsupported file format: {ext}", C.RED), file=sys.stderr)
            sys.exit(1)

        banner()
        print_report(result)

        if args.vt:
            vt_key = state._vt_api_key or os.environ.get("VT_API_KEY", "")
            if vt_key:
                vt = virustotal_lookup(result.get("sha256", ""), vt_key)
                print_vt_result(vt)
            else:
                print(c("[!] Set VT_API_KEY env variable for VT lookups.", C.YELLOW))

        if args.output or args.format != "json":
            fmt_map = {"json": "J", "txt": "T", "html": "H", "csv": "C"}
            fmt = fmt_map.get(args.format, "J")
            export_report([result], fmt, args.output or "")
        elif args.output:
            export_report([result], "J", args.output)

    elif args.dir:
        # Batch CLI mode
        if not os.path.isdir(args.dir):
            print(c(f"[✘] Not a directory: {args.dir}", C.RED), file=sys.stderr)
            sys.exit(1)

        banner()
        results = _batch_scanner.scan_directory(
            args.dir, args.min_score, args.threads)

        print_statistics(results)

        if results:
            fmt_map = {"json": "J", "txt": "T", "html": "H", "csv": "C"}
            fmt = fmt_map.get(args.format, "J")
            export_report(results, fmt, args.output or "")

    else:
        # Interactive menu
        banner()
        main_menu()
