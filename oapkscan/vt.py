from .common import *  # noqa: F401,F403
from .deps import requests_mod
from .ui import C, c, section




# ═══════════════════════════════════════════════════════════════════════════
#   VIRUSTOTAL LOOKUP (optional — requires requests)
# ═══════════════════════════════════════════════════════════════════════════

def virustotal_lookup(sha256: str, api_key: str) -> dict:
    if not requests_mod:
        print(c("  [!] pip install requests  to enable VT lookup", C.YELLOW))
        return {}
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    try:
        resp = requests_mod.get(url, headers={"x-apikey": api_key}, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            stats = data.get("data", {}).get("attributes",
                    {}).get("last_analysis_stats", {})
            return {"malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless":   stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "sha256": sha256}
        elif resp.status_code == 404:
            return {"error": "Not found in VT database"}
        else:
            return {"error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}



def print_vt_result(vt: dict):
    if not vt: return
    if vt.get("error"):
        print(c(f"  [VT] {vt['error']}", C.YELLOW))
        return
    m = vt.get("malicious", 0)
    s = vt.get("suspicious", 0)
    section(f"VirusTotal Result — {m} detections")
    clr = C.RED + C.BOLD if m > 5 else C.YELLOW if m > 0 else C.GREEN
    harmless = vt.get("harmless", 0)
    print(f"  {c('│', C.YELLOW)}  "
          f"{c(f'Malicious: {m}', clr)}  "
          f"{c(f'Suspicious: {s}', C.YELLOW)}  "
          f"{c(f'Harmless: {harmless}', C.GREEN)}")
