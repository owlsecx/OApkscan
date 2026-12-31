"""One file or a folder of them."""

from __future__ import annotations

import datetime
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, List

from .accepted import split_accepted
from .apk import analyse_apk
from .ipa import analyse_ipa
from .models import NotAnApp, file_hashes
from .risk import RiskScore, judge
from .util import _log, harmless

ANDROID = (".apk", ".aab", ".xapk", ".apks", ".apkm")
SUPPORTED = ANDROID + (".ipa",)


def blank_result(path: str) -> Dict[str, Any]:
    ios = path.lower().endswith(".ipa")
    r: Dict[str, Any] = {"file": Path(path).name, "path": str(Path(path).resolve()), "type": "IPA" if ios else Path(path).suffix[1:].upper(),
                         "scanned": datetime.datetime.now().isoformat(timespec="seconds"), "error": "", "size_bytes": 0, "sha256": "", "sha1": "", "md5": "",
                         "secrets": [], "embedded_urls": [], "embedded_ips": [], "malware_hits": [], "suspicious_libs": [], "code_hits": [],
                         "unread": [], "findings": [], "accepted": [], "risk_score": None, "verdict": "NOT JUDGED"}
    if ios:
        r.update(bundle_id="", bundle_name="", version="", min_ios="", privacy_keys=[], entitlements=[], risky_entitlements=[], frameworks=[], dylibs=[], linked=[], architectures=[], profile={})
    else:
        r.update(package_name="", version_name="", version_code="", min_sdk="", target_sdk="", permissions=[], dangerous_perms=[], dangerous_intents=[],
                 exported_comps=[], deep_links=[], dex_files=[], native_libs=[], ad_sdks=[], obfuscation={}, signing={}, certificate={}, network_config={})
    return r


def analyse(path: str, accepted: List[Dict[str, str]] = ()) -> Dict[str, Any]:
    """Never raises for a bad file: "error" says why it was not judged."""
    result = blank_result(path)
    rs = RiskScore()
    try:
        result["size_bytes"] = os.path.getsize(path)
        result.update(file_hashes(path))
        (analyse_ipa if path.lower().endswith(".ipa") else analyse_apk)(path, result, rs)
    except (NotAnApp, OSError) as e:
        result["error"] = str(e)
    if result["unread"] and not result["error"]:
        rs.add("not-everything-read", 0, f"{len(result['unread'])} part(s) could not be looked at", "; ".join(result["unread"][:5]), "medium")
    result = harmless(result)
    findings = [dict(harmless(f), app=result.get("package_name") or result.get("bundle_id", ""), file=result["file"], sha256=result["sha256"]) for f in rs.findings]
    kept, done, _notes = split_accepted(findings, list(accepted))
    result["accepted"] = [[f, e] for f, e in done]
    result["findings"] = kept
    judge(result)
    _log.info("%s: %s", result["file"], result["error"] or result["verdict"])
    return result


def app_files(folder: str) -> List[str]:
    return sorted(str(p) for p in Path(folder).rglob("*") if p.suffix.lower() in SUPPORTED and p.is_file())


def scan_folder(files: List[str], threads: int, accepted: List[Dict[str, str]], done: Callable[[int, Dict[str, Any]], None]) -> List[Dict[str, Any]]:
    """All of them, the worst first and those that were not judged last"""
    results = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        try:
            for i, job in enumerate(as_completed([pool.submit(analyse, f, accepted) for f in files]), 1):
                results.append(job.result())
                done(i, results[-1])
        except KeyboardInterrupt:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
    return sorted(results, key=lambda r: (r["risk_score"] is None, -(r["risk_score"] or 0), r["file"]))
