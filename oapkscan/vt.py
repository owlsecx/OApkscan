"""What VirusTotal knows about the file. Only its SHA-256 is sent, and only when asked for."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict

from .ui import C, c, section


def virustotal_lookup(sha256: str, api_key: str) -> Dict[str, Any]:
    request = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:
            stats = json.load(answer)["data"]["attributes"]["last_analysis_stats"]
            return {k: int(stats.get(k, 0)) for k in ("malicious", "suspicious", "harmless", "undetected")}
    except urllib.error.HTTPError as e:
        return {"error": {404: "VirusTotal does not know this file", 401: "the key is not valid", 429: "too many requests"}.get(e.code, f"HTTP {e.code}")}
    except (OSError, ValueError, KeyError, TypeError) as e:
        return {"error": f"no answer: {getattr(e, 'reason', None) or e}"}


def print_vt_result(vt: Dict[str, Any]) -> None:
    section("VirusTotal")
    if vt.get("error"):
        print(c(f"  [!] {vt['error']}", C.YELLOW))
        return
    clr = C.RED + C.BOLD if vt["malicious"] else C.GREEN
    print("  " + c(f"{vt['malicious']} call it malicious", clr) + f", {vt['suspicious']} suspicious, {vt['harmless'] + vt['undetected']} found nothing")
