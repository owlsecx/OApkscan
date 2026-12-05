from .common import *  # noqa: F401,F403




# ═══════════════════════════════════════════════════════════════════════════
#   TERMINAL COLOUR SYSTEM
# ═══════════════════════════════════════════════════════════════════════════

class C:
    RED      = "\033[91m"
    GREEN    = "\033[92m"
    YELLOW   = "\033[93m"
    BLUE     = "\033[94m"
    MAGENTA  = "\033[95m"
    CYAN     = "\033[96m"
    WHITE    = "\033[97m"
    BOLD     = "\033[1m"
    DIM      = "\033[2m"
    ITALIC   = "\033[3m"
    UNDER    = "\033[4m"
    RESET    = "\033[0m"
    ORANGE   = "\033[38;5;214m"
    PINK     = "\033[38;5;213m"
    TEAL     = "\033[38;5;86m"
    GRAY     = "\033[38;5;245m"
    _NO_CLR  = False

    @classmethod
    def disable(cls):
        cls._NO_CLR = True
        for attr in ["RED","GREEN","YELLOW","BLUE","MAGENTA","CYAN","WHITE",
                     "BOLD","DIM","ITALIC","UNDER","RESET","ORANGE","PINK","TEAL","GRAY"]:
            setattr(cls, attr, "")



def c(text: Any, *codes: str) -> str:
    if C._NO_CLR: return str(text)
    return "".join(codes) + str(text) + C.RESET



def _supports_color() -> bool:
    if os.name == "nt":
        return os.environ.get("TERM") == "xterm" or "ANSICON" in os.environ
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()



def banner():
    print(c(BANNER_ART, C.CYAN))
    tag = f"  APK / IPA Static Analysis Engine  v{__version__}"
    print(c(tag, C.MAGENTA + C.BOLD))
    print(c("  Permissions · Secrets · Malware · Obfuscation · Entropy · C2", C.WHITE))
    print()
    print(c("  Author  : ", C.GRAY) + c(__author__, C.CYAN) +
          c("   ·   Website : ", C.GRAY) + c(__website__, C.CYAN))
    print(c("─" * 72, C.CYAN))
    print()



def show_help():
    W = 68
    def _box_line(text="", color_code=C.WHITE, border=C.CYAN):
        inner = f"  {text}"
        pad   = W - len(inner)
        print(c("║", border) + c(inner, color_code) + " " * max(pad, 0) + c("║", border))
    def _sep():
        print(c("╠" + "═" * W + "╣", C.CYAN))
    def _title(text):
        inner = f"  ┌─ {text}"
        pad   = W - len(inner)
        print(c("║", C.CYAN) + c(inner, C.YELLOW + C.BOLD) + " " * max(pad, 0) + c("║", C.CYAN))
    def _item(text):
        inner = f"  │  {text}"
        pad   = W - len(inner)
        print(c("║", C.CYAN) + c(inner, C.WHITE) + " " * max(pad, 0) + c("║", C.CYAN))
    def _blank():
        print(c("║", C.CYAN) + " " * W + c("║", C.CYAN))

    print()
    print(c("╔" + "═" * W + "╗", C.CYAN))
    hdr = "             OAPKSCAN v2.0 — Help & Usage"
    print(c("║", C.CYAN) + c(hdr.center(W), C.BOLD + C.WHITE) + c("║", C.CYAN))
    _sep()

    sections = [
        ("MENU OPTIONS", [
            "[1]  Scan APK / IPA     — Full analysis of a single file",
            "[2]  Batch Scan         — Scan a directory (multi-threaded)",
            "[3]  Permission Ref     — Browse dangerous permissions",
            "[4]  Secret Patterns    — Browse detected secret types",
            "[5]  Statistics         — Session statistics dashboard",
            "[6]  Compare            — Diff two scan results",
            "[H]  Help               — This help page",
            "[E]  Export Session     — Export all session results",
            "[0]  Exit               — Quit OAPKSCAN",
        ]),
        ("APK DETECTION MODULES", [
            "30+ dangerous permissions  ·  stalkerware combos",
            "40+ secret patterns  (AWS · GCP · Azure · Stripe · GitHub …)",
            "50+ known malware & stalkerware package signatures",
            "Suspicious native libs  (Frida · Xposed · Riru · LSPosed)",
            "Code obfuscation / ProGuard / packer detection",
            "Signing certificate anomalies  (debug · expired · weak algo)",
            "20+ ad/tracking SDKs · aggressive tracking detection",
            "Embedded C2 infrastructure  (IPs · Tor .onion domains)",
            "Shannon entropy analysis  (encrypted/packed DEX detection)",
            "Intent filter enumeration  ·  exported component risks",
            "Deep link / custom scheme extraction",
            "Network security config parsing  (cleartext · cert pinning)",
            "Broadcast receiver  ·  dangerous action interception",
            "SDK version CVE mapping  (known vulnerable SDK levels)",
        ]),
        ("IPA DETECTION MODULES", [
            "Privacy usage keys  (mic · camera · GPS · HealthKit)",
            "Risky entitlements  (TCC bypass · sandbox disable · debug)",
            "Hardcoded secrets from Mach-O binary strings",
            "Suspicious dylibs  (Frida gadget · Cydia Substrate)",
            "Known malware bundle ID signatures",
            "Binary architecture detection  (arm64 · armv7 · x86_64)",
            "Weak cryptography API usage patterns",
        ]),
        ("RISK SCORE SCALE", [
            " 0–14   CLEAN       ·  No significant findings",
            "15–34   LOW RISK    ·  Minor issues detected",
            "35–59   SUSPICIOUS  ·  Investigate further",
            "60–79   HIGH RISK   ·  Strong malware indicators",
            "80–100  MALICIOUS   ·  Known malware / stalkerware",
        ]),
        ("SUPPORTED FORMATS", [
            ".apk    Android Package",
            ".xapk   Split APK bundle",
            ".aab    Android App Bundle",
            ".ipa    iOS App Archive",
        ]),
        ("EXPORT FORMATS", [
            "JSON   — machine-readable full report",
            "TXT    — human-readable plain text",
            "HTML   — rich browser report with charts",
            "CSV    — spreadsheet-friendly summary",
        ]),
        ("CLI USAGE", [
            "oapkscan -f app.apk                 — analyse single file",
            "oapkscan -d /path/to/apks            — batch scan directory",
            "oapkscan -f app.apk -o report.json   — save JSON report",
            "oapkscan -f app.apk --format html    — save HTML report",
            "oapkscan -d /apks --threads 8        — parallel batch scan",
            "oapkscan -f app.apk --vt             — VirusTotal hash lookup",
            "oapkscan --no-color -f app.apk       — disable ANSI colours",
        ]),
        ("NOTES", [
            "Use only on apps you own or are authorised to test.",
            "Optional: pip install androguard cryptography requests",
        ]),
    ]
    for title, items in sections:
        _title(title)
        for item in items:
            _item(item)
        _blank()
    print(c("╚" + "═" * W + "╝", C.CYAN))
    print()




# ═══════════════════════════════════════════════════════════════════════════
#   UTILITY HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def clear():
    os.system("cls" if os.name == "nt" else "clear")



def pause():
    input(c("\n  [↩] Press Enter to return to menu…", C.YELLOW))



def print_header(title: str):
    print()
    print(c("─" * 72, C.CYAN))
    print(c(f"  {title}", C.BOLD + C.CYAN))
    print(c("─" * 72, C.CYAN))



def section(title: str):
    print()
    print(c(f"  ┌─ {title}", C.YELLOW + C.BOLD))



def _progress_bar(done: int, total: int, width: int = 30) -> str:
    if total == 0: return ""
    pct   = done / total
    filled = int(width * pct)
    bar   = "█" * filled + "░" * (width - filled)
    return f"{c(bar, C.CYAN)}  {c(f'{done}/{total}', C.WHITE)}  {c(f'{pct*100:.0f}%', C.DIM)}"
