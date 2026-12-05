from .common import *  # noqa: F401,F403
from .ipa import IPAAnalyser
from .ui import C, c, section
from .util import _clean, _fmt_size, _truncate




# ═══════════════════════════════════════════════════════════════════════════
#   REPORT PRINTER
# ═══════════════════════════════════════════════════════════════════════════

def print_report(r: dict):
    rs = r.get("_rs")

    # ── File info ──────────────────────────────────────────────────────────
    section("File Information")
    rows = [
        ("File",    r.get("file", "?")),
        ("Type",    r.get("type", "?")),
        ("Size",    _fmt_size(r.get("size_bytes", 0))),
        ("SHA-256", r.get("sha256", "")[:48] + "…"),
        ("SHA-1",   r.get("sha1", "")[:40]),
        ("MD5",     r.get("md5", "")),
    ]
    for k, v in rows:
        if v and v != "…":
            print(f"  {c('│', C.YELLOW)}  {c(k+':', C.CYAN):<14} {c(v, C.WHITE)}")

    # ── APK-specific ───────────────────────────────────────────────────────
    if r.get("type") == "APK":
        section("Application Identity")
        ident = [
            ("Package",    r.get("package_name", "")),
            ("Version",    r.get("version_name", "")),
            ("Version Code", r.get("version_code", "")),
            ("Min SDK",    r.get("min_sdk", "")),
            ("Target SDK", r.get("target_sdk", "")),
            ("DEX files",  str(len(r.get("dex_files", [])))),
        ]
        for k, v in ident:
            if v:
                print(f"  {c('│', C.YELLOW)}  {c(k+':', C.CYAN):<16} {c(v, C.WHITE)}")

        # SDK CVEs
        cves = r.get("sdk_cves", [])
        if cves:
            section(f"SDK Vulnerabilities ({len(cves)})")
            for cve in cves:
                print(f"  {c('│', C.YELLOW)}  {c('⚠', C.ORANGE)}  {c(cve, C.YELLOW)}")

        # Dangerous permissions
        dp = r.get("dangerous_perms", [])
        if dp:
            section(f"Dangerous Permissions ({len(dp)})")
            for p in sorted(dp, key=lambda x:
                    {"critical":0,"high":1,"medium":2,"low":3}.get(x["severity"],4)):
                clr   = (C.RED + C.BOLD if p["severity"] == "critical"
                         else C.RED if p["severity"] == "high" else C.YELLOW)
                sev_s = p["severity"].upper()[:3]
                short = p["permission"].replace("android.permission.", "")
                print(f"  {c('│', C.YELLOW)}  {c('['+sev_s+']', clr):<14} "
                      f"{c(short, C.WHITE):<42} {c(p['description'], C.DIM)}")

        # Malware hits
        if r.get("malware_hits"):
            section("⚠ Known Malware / Stalkerware Signatures")
            for h in r["malware_hits"]:
                print(f"  {c('│', C.YELLOW)}  {c('[!!!]', C.RED + C.BOLD)}  "
                      f"{c(h['description'], C.RED + C.BOLD)}")

        # Exported components
        exp = r.get("exported_comps", [])
        if exp:
            section(f"Exported Components ({len(exp)})")
            for e in exp[:10]:
                print(f"  {c('│', C.YELLOW)}  {c('→', C.YELLOW)}  "
                      f"{c(e['type'], C.DIM):<12} {c(_truncate(e['name'], 55), C.WHITE)}")

        # Deep links
        dl = r.get("deep_links", [])
        if dl:
            section(f"Deep Links / Custom Schemes ({len(dl)})")
            for d in dl[:8]:
                print(f"  {c('│', C.YELLOW)}  {c('→', C.CYAN)}  {c(d, C.WHITE)}")

        # Network config
        nc = r.get("network_config", {})
        if nc.get("cleartext_permitted"):
            section("Network Security Config — RISK")
            print(f"  {c('│', C.YELLOW)}  {c('[!]', C.RED)}  "
                  f"{c('Cleartext HTTP traffic PERMITTED', C.RED)}")
        if nc.get("cert_pinning"):
            section("Certificate Pinning")
            print(f"  {c('│', C.YELLOW)}  {c('[✔]', C.GREEN)}  "
                  f"{c('Certificate pinning configured', C.GREEN)}")

        # Entropy
        ent = r.get("entropy", {})
        if ent.get("high_entropy_dex"):
            section("Entropy Analysis — HIGH")
            print(f"  {c('│', C.YELLOW)}  {c('[!]', C.RED)}  "
                  f"{c('DEX entropy: ' + str(ent.get('max_dex_entropy', 0)), C.RED)}"
                  f"  {c('(>7.2 → packed/encrypted)', C.DIM)}")
        for a in ent.get("high_entropy_assets", [])[:3]:
            print(f"  {c('│', C.YELLOW)}  {c('[!]', C.ORANGE)}  "
                  f"{c('High-entropy asset: ' + _truncate(a['file'], 40), C.ORANGE)}")

        # Obfuscation
        obf = r.get("obfuscation", {})
        if obf.get("likely_obfuscated"):
            section("Code Obfuscation")
            for ind in obf.get("indicators", []):
                print(f"  {c('│', C.YELLOW)}  {c('→', C.YELLOW)}  {c(ind, C.WHITE)}")
            if obf.get("packer"):
                print(f"  {c('│', C.YELLOW)}  {c('[!]', C.RED)}  "
                      f"{c('Packer detected: ' + obf['packer'], C.RED)}")

    # ── IPA-specific ───────────────────────────────────────────────────────
    else:
        section("Application Identity")
        ipa_ident = [
            ("Bundle ID",  r.get("bundle_id", "")),
            ("Name",       r.get("bundle_name", "")),
            ("Version",    r.get("version", "")),
            ("Min iOS",    r.get("min_ios", "")),
            ("Architectures", ", ".join(r.get("architectures", []))),
        ]
        for k, v in ipa_ident:
            if v:
                print(f"  {c('│', C.YELLOW)}  {c(k+':', C.CYAN):<18} {c(v, C.WHITE)}")

        priv = r.get("privacy_keys", [])
        if priv:
            section(f"Privacy Permissions ({len(priv)})")
            for p in priv:
                sev = next((s for k, (s, d) in IPAAnalyser.PRIVACY_KEYS.items()
                            if k == p["key"]), "medium")
                clr = (C.RED if sev in ("critical",) else
                       C.YELLOW if sev == "high" else C.GREEN)
                print(f"  {c('│', C.YELLOW)}  {c('→', clr)}  "
                      f"{c(p['desc'], C.WHITE):<40} "
                      f"{c(_truncate(p['usage'], 40), C.DIM)}")

        re_ = r.get("risky_entitlements", [])
        if re_:
            section(f"Risky Entitlements ({len(re_)})")
            for e in re_:
                sev = e.get("severity", "medium")
                clr = C.RED + C.BOLD if sev == "critical" else C.RED
                print(f"  {c('│', C.YELLOW)}  {c('[!]', clr)}  "
                      f"{c(e['desc'], C.WHITE):<40} "
                      f"{c(_truncate(e['key'], 50), C.DIM)}")

        if r.get("malware_hits"):
            section("⚠ Known Malware Signatures")
            for h in r["malware_hits"]:
                print(f"  {c('│', C.YELLOW)}  {c('[!!!]', C.RED + C.BOLD)}  "
                      f"{c(h['description'], C.RED + C.BOLD)}")

    # ── Shared sections ────────────────────────────────────────────────────
    # Secrets
    secs = r.get("secrets", [])
    if secs:
        section(f"Hardcoded Secrets ({len(secs)})")
        for s in secs[:15]:
            clr     = C.RED + C.BOLD if s["severity"] == "critical" else C.RED
            preview = _truncate(s["value"], 45)
            print(f"  {c('│', C.YELLOW)}  {c('[!]', clr)}  "
                  f"{c(s['label'], C.WHITE):<38} {c(preview, C.YELLOW)}")
        if len(secs) > 15:
            print(f"  {c('│', C.YELLOW)}  {c(f'… +{len(secs)-15} more (see JSON export)', C.DIM)}")

    # String hits
    sh = r.get("strings_hits", [])
    if sh:
        section(f"Suspicious Code Patterns ({len(sh)})")
        for h in sh[:12]:
            sev = h.get("severity", "medium")
            clr = (C.RED + C.BOLD if sev == "critical"
                   else C.RED if sev == "high" else C.YELLOW)
            print(f"  {c('│', C.YELLOW)}  {c('['+sev.upper()[:3]+']', clr):<14} "
                  f"{c(h['label'], C.WHITE):<40} {c(_truncate(h['match'], 35), C.DIM)}")

    # IPs
    ips = r.get("embedded_ips", [])
    if ips:
        section(f"Hardcoded IP Addresses ({len(ips)})")
        for ip in ips[:12]:
            print(f"  {c('│', C.YELLOW)}  {c('→', C.YELLOW)}  {c(ip, C.WHITE)}")

    # URLs
    urls = r.get("embedded_urls", [])
    if urls:
        section(f"Embedded URLs ({len(urls)})")
        for url in urls[:8]:
            print(f"  {c('│', C.YELLOW)}  {c('→', C.DIM)}  "
                  f"{c(_truncate(url, 75), C.WHITE)}")

    # Ad SDKs
    sdks = r.get("ad_sdks", [])
    if sdks:
        section(f"Ad / Tracking SDKs ({len(sdks)})")
        print(f"  {c('│', C.YELLOW)}  {c(', '.join(sdks), C.DIM)}")

    # Certificate
    cert = r.get("certificate", {})
    if cert.get("found") and cert.get("subject"):
        section("Signing Certificate")
        cert_rows = [
            ("Subject",    cert.get("subject", "")),
            ("Issuer",     cert.get("issuer", "")),
            ("Valid From", cert.get("valid_from", "")[:10]),
            ("Valid To",   cert.get("valid_to", "")[:10]),
            ("Sig Algo",   cert.get("sig_algo", "")),
        ]
        for k, v in cert_rows:
            if v:
                extra = ""
                if k == "Valid To" and cert.get("expired"):
                    extra = f"  {c('[EXPIRED]', C.RED)}"
                print(f"  {c('│', C.YELLOW)}  {c(k+':', C.CYAN):<14} {c(v, C.WHITE)}{extra}")

    # Risk score
    if rs:
        rs.print_report()



def export_json(results: list, path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(_clean(results), f, indent=2, ensure_ascii=False, default=str)
    print(c(f"\n  [✔] JSON saved: {path}", C.GREEN))



def export_txt(results: list, path: str):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"OAPKSCAN v{__version__} Report — {ts}\n")
        f.write(f"Author: {__author__}  |  Website: {__website__}\n")
        f.write("=" * 72 + "\n\n")
        for r in results:
            f.write(f"File    : {r.get('file','?')}\n")
            f.write(f"Type    : {r.get('type','?')}\n")
            f.write(f"SHA-256 : {r.get('sha256','')}\n")
            f.write(f"Score   : {r.get('risk_score',0)}/100 — {r.get('verdict','?')}\n")
            f.write("─" * 60 + "\n")
            for fn in r.get("findings", []):
                if fn["points"] > 0:
                    f.write(f"  [{fn['severity'].upper():<8}] +{fn['points']:>3}  "
                            f"{fn['label']}")
                    if fn.get("detail"):
                        f.write(f": {fn['detail']}")
                    f.write("\n")
            f.write("\n")
    print(c(f"\n  [✔] TXT saved: {path}", C.GREEN))



def export_csv(results: list, path: str):
    fields = ["file", "type", "sha256", "md5", "size_mb",
              "risk_score", "verdict", "package_name",
              "version_name", "min_sdk", "target_sdk"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in results:
            w.writerow({k: r.get(k, "") for k in fields})
    print(c(f"\n  [✔] CSV saved: {path}", C.GREEN))



def export_html(results: list, path: str):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _sev_badge(sev: str) -> str:
        colors = {"critical": "#e53e3e", "high": "#dd6b20",
                  "medium": "#d69e2e", "low": "#38a169", "info": "#3182ce"}
        bg = colors.get(sev, "#718096")
        return (f'<span style="background:{bg};color:#fff;padding:1px 6px;'
                f'border-radius:3px;font-size:11px;font-weight:600">'
                f'{sev.upper()}</span>')

    def _score_color(score: int) -> str:
        if score >= 80: return "#e53e3e"
        if score >= 60: return "#dd6b20"
        if score >= 35: return "#d69e2e"
        if score >= 15: return "#d69e2e"
        return "#38a169"

    cards = []
    for r in results:
        score   = r.get("risk_score", 0)
        verdict = r.get("verdict", "?")
        sc_clr  = _score_color(score)
        pct     = score

        findings_rows = "".join(
            f"<tr>"
            f"<td>{_sev_badge(fn['severity'])}</td>"
            f"<td>+{fn['points']}</td>"
            f"<td>{html.escape(fn['label'])}</td>"
            f"<td style='color:#718096;font-size:12px'>"
            f"{html.escape(fn.get('detail','')[:60])}</td>"
            f"</tr>"
            for fn in sorted(r.get("findings", []),
                             key=lambda x: x["points"], reverse=True)
            if fn["points"] > 0
        )

        perms_html = "".join(
            f"<li>{_sev_badge(p['severity'])} "
            f"{html.escape(p['permission'].replace('android.permission.',''))}"
            f" — {html.escape(p['description'])}</li>"
            for p in r.get("dangerous_perms", [])
        )

        secrets_html = "".join(
            f"<li>{_sev_badge(s['severity'])} "
            f"<strong>{html.escape(s['label'])}</strong>: "
            f"<code>{html.escape(s['value'][:50])}</code></li>"
            for s in r.get("secrets", [])[:10]
        )

        cards.append(f"""
<div class="card">
  <div class="card-header">
    <div>
      <div class="file-name">{html.escape(r.get('file','?'))}</div>
      <div class="file-meta">
        {html.escape(r.get('type','?'))} &nbsp;·&nbsp;
        {r.get('size_mb',0)} MB &nbsp;·&nbsp;
        {html.escape(r.get('package_name', r.get('bundle_id','')))}
      </div>
    </div>
    <div class="score-badge" style="background:{sc_clr}">
      <div class="score-num">{score}</div>
      <div class="score-verdict">{verdict}</div>
    </div>
  </div>

  <div class="progress-wrap">
    <div class="progress-bar" style="width:{pct}%;background:{sc_clr}"></div>
  </div>

  <div class="grid-2">
    <div>
      <div class="section-title">Hashes</div>
      <div class="mono">SHA256: {r.get('sha256','')[:32]}…</div>
      <div class="mono">MD5: {r.get('md5','')}</div>
    </div>
    <div>
      <div class="section-title">Identity</div>
      <div>Version: {html.escape(str(r.get('version_name', r.get('version',''))))}</div>
      <div>Min SDK / iOS: {html.escape(str(r.get('min_sdk', r.get('min_ios',''))))}</div>
    </div>
  </div>

  {"<div class='section-title'>Dangerous Permissions</div><ul class='list'>" + perms_html + "</ul>" if perms_html else ""}
  {"<div class='section-title'>Hardcoded Secrets</div><ul class='list'>" + secrets_html + "</ul>" if secrets_html else ""}

  <div class="section-title">Risk Findings</div>
  <table class="findings-table">
    <thead><tr><th>Severity</th><th>Score</th><th>Finding</th><th>Detail</th></tr></thead>
    <tbody>{findings_rows}</tbody>
  </table>
</div>
""")

    html_out = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OAPKSCAN Report — {ts}</title>
<style>
  :root {{
    --bg: #0f1117; --surface: #1a1d2e; --border: #2d3148;
    --text: #e2e8f0; --muted: #718096; --accent: #63b3ed;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: -apple-system, 'Segoe UI', sans-serif; padding: 24px; }}
  h1 {{ color: var(--accent); font-size: 24px; margin-bottom: 4px; }}
  .subtitle {{ color: var(--muted); font-size: 13px; margin-bottom: 24px; }}
  .summary-bar {{ display: flex; gap: 16px; margin-bottom: 32px; flex-wrap: wrap; }}
  .stat {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 12px 20px; }}
  .stat-num {{ font-size: 28px; font-weight: 700; }}
  .stat-lbl {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 24px; }}
  .card-header {{ display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px; gap: 16px; }}
  .file-name {{ font-size: 18px; font-weight: 600; color: var(--accent); word-break: break-all; }}
  .file-meta {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
  .score-badge {{ border-radius: 8px; padding: 8px 16px; text-align: center; min-width: 90px; flex-shrink: 0; }}
  .score-num {{ font-size: 28px; font-weight: 800; color: #fff; }}
  .score-verdict {{ font-size: 11px; font-weight: 600; color: rgba(255,255,255,0.85); text-transform: uppercase; letter-spacing: 0.06em; }}
  .progress-wrap {{ height: 6px; background: #2d3148; border-radius: 3px; margin-bottom: 16px; }}
  .progress-bar {{ height: 100%; border-radius: 3px; transition: width 0.4s; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }}
  .section-title {{ font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin: 14px 0 6px; }}
  .mono {{ font-family: monospace; font-size: 12px; color: var(--muted); word-break: break-all; }}
  .list {{ list-style: none; padding: 0; }}
  .list li {{ padding: 3px 0; font-size: 13px; border-bottom: 1px solid var(--border); }}
  .list li:last-child {{ border-bottom: none; }}
  .findings-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  .findings-table th {{ text-align: left; padding: 6px 8px; color: var(--muted); font-size: 11px; text-transform: uppercase; border-bottom: 1px solid var(--border); }}
  .findings-table td {{ padding: 5px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  .findings-table tr:last-child td {{ border-bottom: none; }}
  code {{ background: #2d3148; border-radius: 3px; padding: 1px 4px; font-size: 12px; }}
  @media (max-width: 600px) {{ .grid-2 {{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
<h1>🦉 OAPKSCAN v{__version__} Report</h1>
<p class="subtitle">Generated {ts} &nbsp;·&nbsp; {__website__} &nbsp;·&nbsp; {len(results)} app(s) analysed</p>

<div class="summary-bar">
  <div class="stat">
    <div class="stat-num">{len(results)}</div>
    <div class="stat-lbl">Apps Scanned</div>
  </div>
  <div class="stat">
    <div class="stat-num" style="color:#e53e3e">{sum(1 for r in results if r.get('risk_score',0)>=80)}</div>
    <div class="stat-lbl">Malicious</div>
  </div>
  <div class="stat">
    <div class="stat-num" style="color:#dd6b20">{sum(1 for r in results if 60<=r.get('risk_score',0)<80)}</div>
    <div class="stat-lbl">High Risk</div>
  </div>
  <div class="stat">
    <div class="stat-num" style="color:#d69e2e">{sum(1 for r in results if 35<=r.get('risk_score',0)<60)}</div>
    <div class="stat-lbl">Suspicious</div>
  </div>
  <div class="stat">
    <div class="stat-num" style="color:#38a169">{sum(1 for r in results if r.get('risk_score',0)<35)}</div>
    <div class="stat-lbl">Clean / Low</div>
  </div>
</div>

{"".join(cards)}

<p style="color:var(--muted);font-size:12px;text-align:center;margin-top:32px">
  OAPKSCAN v{__version__} — {__website__} — {__author__} —
  Use only on apps you own or are authorised to test.
</p>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html_out)
    print(c(f"\n  [✔] HTML report saved: {path}", C.GREEN))




def export_report(results: list, fmt: str = "J", custom_path: str = ""):
    ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = f"oapkscan_{ts}"
    ext_map = {"J": ".json", "T": ".txt", "C": ".csv", "H": ".html"}
    ext  = ext_map.get(fmt.upper(), ".json")
    path = custom_path if custom_path else base + ext
    dispatch = {
        "J": export_json,
        "T": export_txt,
        "C": export_csv,
        "H": export_html,
    }
    fn = dispatch.get(fmt.upper(), export_json)
    fn(results, path)
    return path
