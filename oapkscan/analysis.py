from .common import *  # noqa: F401,F403
from .ui import C, c, print_header, section
from .util import _truncate




# ═══════════════════════════════════════════════════════════════════════════
#   SESSION STATISTICS
# ═══════════════════════════════════════════════════════════════════════════

def print_statistics(results: list):
    if not results:
        print(c("\n  [!] No results in session yet.", C.YELLOW)); return

    print_header("Session Statistics Dashboard")
    total   = len(results)
    malicious  = sum(1 for r in results if r.get("risk_score", 0) >= 80)
    high_risk  = sum(1 for r in results if 60 <= r.get("risk_score", 0) < 80)
    suspicious = sum(1 for r in results if 35 <= r.get("risk_score", 0) < 60)
    clean      = sum(1 for r in results if r.get("risk_score", 0) < 35)
    avg_score  = sum(r.get("risk_score", 0) for r in results) / total

    section("Overview")
    def _stat(label, value, total=total, clr=C.WHITE):
        bar_w = int((value / total) * 20) if total else 0
        bar   = "█" * bar_w + "░" * (20 - bar_w)
        pct   = f"{value/total*100:.0f}%" if total else "0%"
        print(f"  {c('│', C.YELLOW)}  {c(label, C.CYAN):<16} "
              f"{c(bar, clr)}  {c(str(value), C.BOLD + C.WHITE):<4} "
              f"{c(f'({pct})', C.DIM)}")

    _stat("Malicious",  malicious,  clr=C.RED + C.BOLD)
    _stat("High Risk",  high_risk,  clr=C.RED)
    _stat("Suspicious", suspicious, clr=C.YELLOW)
    _stat("Clean/Low",  clean,      clr=C.GREEN)
    print(f"\n  {c('│', C.YELLOW)}  {c('Average Score :', C.CYAN)} "
          f"{c(f'{avg_score:.1f}/100', C.BOLD + C.WHITE)}")

    # Most common findings
    finding_counts: Counter = Counter()
    for r in results:
        for fn in r.get("findings", []):
            if fn["points"] > 0:
                finding_counts[fn["label"]] += 1

    section("Top 10 Most Common Findings")
    for label, cnt in finding_counts.most_common(10):
        bar_w = int(cnt / total * 20) if total else 0
        bar   = "█" * bar_w + "░" * (20 - bar_w)
        print(f"  {c('│', C.YELLOW)}  {c(bar, C.CYAN)}  "
              f"{c(str(cnt), C.BOLD + C.WHITE):<4} "
              f"{c(_truncate(label, 50), C.WHITE)}")

    # Permission frequency
    perm_counts: Counter = Counter()
    for r in results:
        for p in r.get("dangerous_perms", []):
            short = p["permission"].replace("android.permission.", "")
            perm_counts[short] += 1

    if perm_counts:
        section("Top 8 Dangerous Permissions")
        for perm, cnt in perm_counts.most_common(8):
            print(f"  {c('│', C.YELLOW)}  {c(perm, C.WHITE):<48} "
                  f"{c(str(cnt), C.CYAN)} app(s)")




# ═══════════════════════════════════════════════════════════════════════════
#   COMPARE MODE  (diff two scan results)
# ═══════════════════════════════════════════════════════════════════════════

def compare_results(r1: dict, r2: dict):
    print_header(f"Comparison: {r1.get('file','?')}  vs  {r2.get('file','?')}")

    s1 = r1.get("risk_score", 0)
    s2 = r2.get("risk_score", 0)
    diff = s2 - s1
    diff_str = (f"+{diff}" if diff > 0 else str(diff)) if diff != 0 else "="
    diff_clr = C.RED if diff > 0 else C.GREEN if diff < 0 else C.WHITE

    print(f"\n  {c('Risk Score', C.CYAN)}:  "
          f"{c(str(s1), C.WHITE)}  →  {c(str(s2), C.WHITE)}  "
          f"({c(diff_str, diff_clr)})")
    print(f"  {c('Verdict', C.CYAN)}:    "
          f"{c(r1.get('verdict','?'), C.WHITE)}  →  "
          f"{c(r2.get('verdict','?'), C.WHITE)}")

    # Permissions diff
    p1 = set(r1.get("permissions", []))
    p2 = set(r2.get("permissions", []))
    added   = p2 - p1
    removed = p1 - p2
    if added or removed:
        section("Permissions Diff")
        for p in sorted(added):
            short = p.replace("android.permission.", "")
            print(f"  {c('│', C.YELLOW)}  {c('[+]', C.RED)}  {c(short, C.WHITE)}")
        for p in sorted(removed):
            short = p.replace("android.permission.", "")
            print(f"  {c('│', C.YELLOW)}  {c('[-]', C.GREEN)}  {c(short, C.DIM)}")

    # Findings diff
    f1 = {fn["label"] for fn in r1.get("findings", []) if fn["points"] > 0}
    f2 = {fn["label"] for fn in r2.get("findings", []) if fn["points"] > 0}
    new_f = f2 - f1
    rem_f = f1 - f2
    if new_f or rem_f:
        section("New / Resolved Findings")
        for lbl in sorted(new_f):
            print(f"  {c('│', C.YELLOW)}  {c('[NEW]', C.RED)}  {c(lbl, C.WHITE)}")
        for lbl in sorted(rem_f):
            print(f"  {c('│', C.YELLOW)}  {c('[FIX]', C.GREEN)}  {c(lbl, C.DIM)}")





# ═══════════════════════════════════════════════════════════════════════════
#   NEW: Signing Certificate Fingerprints + Permission Heatmap
# ═══════════════════════════════════════════════════════════════════════════

def extract_cert_fingerprints(app: "AppFile") -> List[Dict[str, str]]:
    """Extract SHA1/SHA256 fingerprints from META-INF certs (DER/PEM)."""
    certs = []
    for name in app.namelist():
        low = name.lower()
        if not (low.startswith("meta-inf/") and (low.endswith(".rsa") or low.endswith(".dsa")
                or low.endswith(".ec") or low.endswith(".pem") or low.endswith(".cer"))):
            continue
        data = app.read(name, maxsize=1_000_000)
        if not data:
            continue
        entry = {"file": name, "size": str(len(data)),
                 "sha1": hashlib.sha1(data).hexdigest(),
                 "sha256": hashlib.sha256(data).hexdigest()}
        # Detect PEM vs DER
        if data.startswith(b"-----BEGIN"):
            entry["format"] = "PEM"
        else:
            entry["format"] = "DER/PKCS7"
        certs.append(entry)
    return certs




def build_permission_heatmap(permissions: List[str]) -> Dict[str, Any]:
    """Group dangerous permissions into risk buckets for reporting."""
    buckets = {"critical": [], "high": [], "medium": [], "low": [], "other": []}
    for perm in permissions:
        info = DANGEROUS_PERMISSIONS.get(perm)
        if info:
            sev, desc = info
            buckets.setdefault(sev, []).append({"permission": perm, "desc": desc})
        else:
            buckets["other"].append({"permission": perm, "desc": ""})
    return {
        "counts": {k: len(v) for k, v in buckets.items()},
        "buckets": buckets,
        "stalkerware_combo": (
            any("RECORD_AUDIO" in p for p in permissions)
            and any("ACCESS_FINE_LOCATION" in p or "ACCESS_BACKGROUND_LOCATION" in p for p in permissions)
            and any("READ_SMS" in p or "READ_CONTACTS" in p for p in permissions)
        ),
    }




def detect_signing_scheme(app: "AppFile") -> Dict[str, bool]:
    """Detect APK Signature Scheme v1/v2/v3 presence from archive layout."""
    names = {n.lower() for n in app.namelist()}
    v1 = any(n.startswith("meta-inf/") and (n.endswith(".rsa") or n.endswith(".dsa")
              or n.endswith(".ec")) for n in names)
    # v2/v3 live in APK Signing Block before central directory — probe EOCD
    v2 = v3 = False
    try:
        with open(app.path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 65557))
            tail = f.read()
        # Look for APK Sig Block magic: "APK Sig Block 42"
        magic = b"APK Sig Block 42"
        if magic in tail:
            v2 = True
            # v3 ID = 0x1b93ad61, v2 ID = 0x7109871a — best-effort scan
            if b"\x1b\x93\xad\x61" in tail or b"\x61\xad\x93\x1b" in tail:
                v3 = True
    except Exception:
        pass
    return {"v1_jar": v1, "v2_apk": v2, "v3_apk": v3}
