"""Results on the screen and as TXT, JSON, CSV or HTML."""

from __future__ import annotations

import csv
import datetime
import io
import json
import os
from typing import Any, Dict, List

from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __tool__, __version__, __website__
from .risk import SEV_COLORS, VERDICT_COLORS
from .ui import C, c, field, line, section
from .util import fmt_size

SHOWN = 15


def verdict_text(r: Dict[str, Any]) -> str:
    return f"NOT JUDGED — {r['error']}" if r["error"] else f"{r['risk_score']}/100 — {r['verdict']}"


def identity_rows(r: Dict[str, Any]) -> List[tuple]:
    rows = [("File", r["file"]), ("Type", r["type"]), ("Size", fmt_size(r["size_bytes"])), ("SHA-256", r["sha256"]), ("SHA-1", r["sha1"]), ("MD5", r["md5"])]
    if r["type"] == "IPA":
        rows += [("Bundle ID", r["bundle_id"]), ("Name", r["bundle_name"]), ("Version", r["version"]), ("Min iOS", r["min_ios"]), ("Processors", ", ".join(r["architectures"]))]
        if r["profile"]:
            rows.append(("Profile", f"{r['profile']['name']} · {r['profile']['team']} · until {r['profile']['expires']}"))
        return [x for x in rows if x[1]]
    rows += [("Package", r["package_name"]), ("Version", " / ".join(x for x in (r["version_name"], r["version_code"]) if x)), ("Android API", f"{r['min_sdk'] or '1'} to {r['target_sdk'] or '?'}" if r["package_name"] else ""),
             ("Code files", len(r["dex_files"]))]
    if r["signing"]:
        rows.append(("Signature", ", ".join(k.split("_")[0] for k, v in r["signing"]["schemes"].items() if v) or "none"))
    cert = r["certificate"]
    if cert:
        rows += [("Signed by", cert["subject"]), ("Certificate", f"sha256 {cert['sha256']}"), ("Valid", f"{cert['valid_from'][:10]} to {cert['valid_to'][:10]}, {cert['sig_algo']}")]
    return [x for x in rows if x[1]]


def _some(title: str, rows: List[str]) -> None:
    if not rows:
        return
    section(f"{title} ({len(rows)})")
    for text in rows[:SHOWN]:
        line(text)
    if len(rows) > SHOWN:
        line(c(f"… {len(rows) - SHOWN} more in a report", C.DIM))


def _sev(sev: str) -> str:
    return c(f"[{sev.upper()[:4]}]".ljust(7), SEV_COLORS[sev])


def print_report(r: Dict[str, Any]) -> None:
    section("App")
    for name, value in identity_rows(r):
        field(name, value)
    if r["error"]:
        print("\n  " + c(verdict_text(r), C.YELLOW + C.BOLD) + "\n")
        return
    if r["type"] == "IPA":
        _some("Asks for", [f"{_sev(k['severity'])} {k['desc'].ljust(28)} {c(k['usage'], C.DIM)}" for k in r["privacy_keys"]])
        _some("Entitlements", [f"{_sev(k['severity'])} {k['desc'].ljust(28)} {c(k['key'], C.DIM)}" for k in r["risky_entitlements"]])
    else:
        _some("Dangerous permissions", [f"{_sev(p['severity'])} {p['permission'].rsplit('.', 1)[-1].ljust(32)} {c(p['description'], C.DIM)}" for p in r["dangerous_perms"]])
        _some("Open to other apps", [f"{e['type']}  {e['name']}" for e in r["exported_comps"]])
        _some("Deep links", r["deep_links"])
        _some("Packing", r["obfuscation"].get("indicators", []))
        _some("Advertising and tracking SDKs", r["ad_sdks"])
    _some("Secrets", [f"{_sev(s['severity'])} {s['label']}  {c(s['value'], C.YELLOW)}" for s in r["secrets"]])
    _some("Addresses", r["embedded_urls"])
    _some("Not looked at", r["unread"])
    if r["accepted"]:
        _some("Accepted, not counted", [f"{f['rule']}  {f['label']}  ({e['reason']})" for f, e in r["accepted"]])
    clr = VERDICT_COLORS[r["verdict"]]
    filled = r["risk_score"] // 5
    print("\n" + c("─" * 72, C.CYAN))
    print(f"  {c('Risk score :', C.CYAN)}  {c('█' * filled + '░' * (20 - filled), clr)}  {c(str(r['risk_score']) + '/100', C.BOLD + C.WHITE)}")
    print(f"  {c('Verdict    :', C.CYAN)}  {c(r['verdict'], clr)}")
    print(c("─" * 72, C.CYAN))
    for f in r["findings"]:
        print(f"  {_sev(f['severity'])} {('+' + str(f['points'])).rjust(3)}  {c(f['label'], C.WHITE)}")
        if f["detail"]:
            print("               " + c(f["detail"] if len(f["detail"]) <= 200 else f["detail"][:199] + "…", C.DIM))
    if not r["findings"]:
        print("  Nothing stands out.")


def as_json(results: List[Dict[str, Any]]) -> str:
    return json.dumps({"tool": __tool__, "version": __version__, "apps": results}, indent=2, ensure_ascii=False)


def as_txt(results: List[Dict[str, Any]]) -> str:
    out = [f"{__tool__} {__version__} — {_now()}", f"{__author__} · {__website__}", "=" * 72]
    for r in results:
        out += [""] + [f"{k.ljust(12)}: {v}" for k, v in identity_rows(r)] + [f"{'Result'.ljust(12)}: {verdict_text(r)}", "─" * 60]
        for f in r["findings"]:
            out.append(f"  [{f['severity'].upper():<8}] +{f['points']:>2}  {f['label']}" + (f": {f['detail']}" if f["detail"] else ""))
        out += [f"  [ACCEPTED] {f['label']}: {e['reason']}" for f, e in r["accepted"]] + [f"  not looked at: {x}" for x in r["unread"]]
    return "\n".join(out) + "\n"


def as_csv(results: List[Dict[str, Any]]) -> str:
    fields = ["file", "type", "sha256", "md5", "size_bytes", "risk_score", "verdict", "error", "package_name", "version_name", "min_sdk", "target_sdk"]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in results:
        w.writerow({**r, "package_name": r.get("package_name") or r.get("bundle_id", ""), "version_name": r.get("version_name") or r.get("version", "")})
    return buf.getvalue()


_CHIP = {"MALICIOUS": "critical", "HIGH RISK": "high", "SUSPICIOUS": "medium", "LOW RISK": "low", "CLEAN": "low", "NOT JUDGED": "info"}


def as_html(results: List[Dict[str, Any]]) -> str:
    """Self-contained page; every text of an app is escaped by the table."""
    body = html_tiles([("Apps", len(results), "")] + [(v.capitalize(), sum(r["verdict"] == v for r in results), "") for v in _CHIP]) + html_search("Filter by file, finding or address…")
    if len(results) > 1:
        body += "<h2>All apps</h2>" + html_table(["Result", "Score", "File", "Package"], [[(html_chip(r["verdict"], _CHIP[r["verdict"]]), ""), "–" if r["risk_score"] is None else r["risk_score"], r["file"], r.get("package_name") or r.get("bundle_id", "")] for r in results], True)
    for r in results:
        body += html_table([r["file"], ""], [["Result", verdict_text(r)]] + [[k, v] for k, v in identity_rows(r)], True)
        if r["error"]:
            continue
        rows = [[(html_chip(f["severity"].upper(), f["severity"]), ""), f"+{f['points']}", f["label"], f["detail"], f["rule"]] for f in r["findings"]]
        body += "<h2>Findings</h2>" + (html_table(["Severity", "Points", "Finding", "Detail", "Rule"], rows, True) if rows else "<p>none</p>")
        if r["accepted"]:
            body += "<h2>Accepted, not counted</h2>" + html_table(["Finding", "Detail", "Reason", "Until"], [[f["label"], f["detail"], e["reason"], e.get("expires") or "–"] for f, e in r["accepted"]])
        for title, rows in (("Permissions", [[p] for p in r.get("permissions", [])]), ("Addresses", [[u] for u in r["embedded_urls"][:1000]]), ("Not looked at", [[u] for u in r["unread"]])):
            if rows:
                body += f"<h2>{title}</h2>" + html_table([title], rows, True)
    return html_page(__tool__, __version__, f"{__author__} · {__website__}", "App analysis", [("Generated", _now())], body,
                     "Read without running the app. A clean result means that nothing known was found.")


FORMATS = {"json": as_json, "txt": as_txt, "html": as_html, "csv": as_csv}


def _now() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def export_report(results: List[Dict[str, Any]], fmt: str, path: str = "") -> str:
    """Writes and returns the file; raises OSError. Reports can hold keys: only for the owner."""
    if not path:
        base = f"oapkscan_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"
        path, n = f"{base}.{fmt}", 1
        while os.path.exists(path):
            n += 1
            path = f"{base}_{n}.{fmt}"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace", newline="") as f:
        f.write(FORMATS[fmt](results))
    print(c(f"\n  [✔] {fmt.upper()} report: {os.path.abspath(path)}", C.GREEN))
    return path
