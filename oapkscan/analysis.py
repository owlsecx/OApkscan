"""Over several results: numbers, differences, signatures and permissions."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

from .risk import SEV_COLORS, THRESHOLDS, VERDICT_COLORS
from .ui import C, c, line, print_header, section


def _bar(value: int, total: int) -> str:
    n = round(20 * value / total) if total else 0
    return "█" * n + "░" * (20 - n)


def print_statistics(results: List[Dict[str, Any]]) -> None:
    if not results:
        print(c("\n  [!] No results in session yet.", C.YELLOW))
        return
    print_header("Session statistics")
    section("Overview")
    judged = [r for r in results if r["risk_score"] is not None]
    for verdict in [v for _, v in THRESHOLDS] + ["NOT JUDGED"]:
        n = sum(r["verdict"] == verdict for r in results)
        line(f"{c(verdict.ljust(12), C.CYAN)} {c(_bar(n, len(results)), VERDICT_COLORS[verdict])}  {n}")
    if judged:
        line(f"{c('Average'.ljust(12), C.CYAN)} {sum(r['risk_score'] for r in judged) / len(judged):.1f}/100")
    for title, counts in (("Most common findings", Counter(x for r in results for x in {f["label"] for f in r["findings"] if f["points"]})),
                          ("Dangerous permissions", Counter(p["permission"].rsplit(".", 1)[-1] for r in results for p in r.get("dangerous_perms", [])))):
        if counts:
            section(title)
            for name, n in counts.most_common(10):
                line(f"{c(_bar(n, len(results)), C.CYAN)} {str(n).rjust(4)}  {name}")


def compare_results(a: Dict[str, Any], b: Dict[str, Any]) -> None:
    print_header(f"{a['file']}  →  {b['file']}")
    line(f"Score: {a['risk_score']} → {b['risk_score']}   Verdict: {a['verdict']} → {b['verdict']}")
    label = lambda f: f["label"] + (f" ({f['detail']})" if f["rule"] in ("secret", "ip-address", "dynamic-host", "onion-host") else "")
    differ = False
    for title, old, new in (("Permissions", set(a.get("permissions", [])), set(b.get("permissions", []))),
                            ("Findings", {label(f) for f in a["findings"]}, {label(f) for f in b["findings"]}),
                            ("Addresses", set(a["embedded_urls"]), set(b["embedded_urls"])),
                            ("Signed by", {a.get("certificate", {}).get("sha256", "")} - {""}, {b.get("certificate", {}).get("sha256", "")} - {""})):
        if old == new:
            continue
        differ = True
        section(title)
        for x in sorted(new - old):
            line(c("[+] ", C.RED) + x)
        for x in sorted(old - new):
            line(c("[-] ", C.GREEN) + x)
    if not differ:
        line("No difference in permissions, findings, addresses and certificate.")


def print_signing(r: Dict[str, Any]) -> None:
    section("Signature schemes")
    signing = r.get("signing") or {"schemes": {}, "certificates": []}
    for name, there in signing["schemes"].items():
        line(f"{c(name.ljust(8), C.CYAN)} {c('yes' if there else 'no', C.GREEN if there else C.DIM)}")
    section("Certificates")
    for cert in signing["certificates"]:
        line(c(cert["subject"], C.WHITE) + c(f"  ({', '.join(cert['from'])})", C.DIM))
        for key in ("issuer", "serial", "valid_from", "valid_to", "sig_algo", "sha1", "sha256"):
            line(f"   {c(key.ljust(11), C.CYAN)} {cert[key]}")
    if not signing["certificates"]:
        line(c("none that can be read", C.DIM))
    section("Permission heatmap")
    counts = Counter(p["severity"] for p in r.get("dangerous_perms", []))
    for sev in ("critical", "high", "medium", "low"):
        line(f"{c(sev.ljust(9), SEV_COLORS[sev])} {str(counts[sev]).rjust(3)}  {c('█' * counts[sev], SEV_COLORS[sev])}")
    line(f"{'other'.ljust(9)} {str(len(r.get('permissions', [])) - sum(p['permission'] in r.get('permissions', []) for p in r.get('dangerous_perms', []))).rjust(3)}")
