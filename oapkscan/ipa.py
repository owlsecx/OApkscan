"""iOS apps: .ipa"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict

from .common import IOS_COMBINATION, IOS_LIBS, JAILBREAK_PATHS, MALWARE_PACKAGES, PRIVACY_KEYS, RISKY_ENTITLEMENTS
from .macho import is_macho, profile_plist, read_macho, read_plist
from .models import AppFile, NotAnApp
from .risk import RiskScore
from .strings_scan import scan_texts, score_texts
from .util import text_runs

_IOS_POINTS = {"critical": 5, "high": 3, "medium": 1, "low": 0}


def analyse_ipa(path: str, result: Dict[str, Any], rs: RiskScore) -> None:
    """Raises NotAnApp if there is nothing to judge."""
    with AppFile(path) as app:
        # frameworks have an Info.plist of their own
        info_name = next((n for n in app.namelist() if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)), "")
        info = read_plist(app.read(info_name)) if info_name else {}
        if not info:
            raise NotAnApp("no readable Payload/….app/Info.plist in it, so it is no iOS app")
        base = info_name[:-len("Info.plist")]
        result.update(bundle_id=str(info.get("CFBundleIdentifier", "")), bundle_name=str(info.get("CFBundleDisplayName") or info.get("CFBundleName", "")),
                      version=str(info.get("CFBundleShortVersionString", "")), min_ios=str(info.get("MinimumOSVersion", "")))
        _privacy(info, result, rs)
        ats = info.get("NSAppTransportSecurity")
        if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
            rs.add("cleartext", 3, "Allows connections without encryption", "NSAllowsArbitraryLoads", "medium")

        texts = []
        main_name = base + str(info.get("CFBundleExecutable", ""))
        main = app.read(main_name)
        program: Dict[str, Any] = {"architectures": [], "encrypted": False, "entitlements": {}, "libraries": []}
        if is_macho(main):
            program = read_macho(main)
            texts += text_runs(main)
        else:
            result["unread"].append(f"{main_name}: no iOS program")
        result.update(architectures=program["architectures"], encrypted=program["encrypted"], linked=program["libraries"])
        if program["encrypted"]:
            result["unread"].append("the program is encrypted by the App Store: its texts could not be searched")
        for name in app.namelist():
            if name in (main_name, info_name) or name.endswith("/"):
                continue
            inside = re.search(r"\.framework/([^/]+)$", name)
            if name.lower().endswith(".dylib") or inside and inside.group(1) + ".framework" in name:
                data = app.read(name)
                if is_macho(data):
                    texts += text_runs(data)
                (result["dylibs"] if name.lower().endswith(".dylib") else result["frameworks"]).append(Path(name).name)
            elif app.size_of(name) < 4 * 1024 * 1024 and Path(name).suffix.lower() in (".plist", ".json", ".js", ".txt", ".xml", ".html", ".cfg", ".strings", ".yml", ".yaml"):
                texts += text_runs(app.read(name))
        for lib in dict.fromkeys(result["dylibs"] + result["frameworks"] + [Path(x).name for x in program["libraries"]]):
            stem = re.sub(r"\.dylib$", "", lib.lower())
            for sig, (sev, what) in IOS_LIBS.items():
                if stem == sig or stem.startswith((sig + "-", sig + "_")):
                    result["suspicious_libs"].append({"lib": lib, "reason": what, "severity": sev})
                    rs.add("suspicious-library", 25 if sev == "critical" else 12, f"Library: {lib}", what, sev)

        profile = profile_plist(app.read(base + "embedded.mobileprovision")) if base + "embedded.mobileprovision" in app.namelist() else {}
        _judge_entitlements({**(profile.get("Entitlements") or {}), **program["entitlements"]}, result, rs)
        if profile:
            everywhere = profile.get("ProvisionsAllDevices") is True
            result["profile"] = {"name": str(profile.get("Name", "")), "team": str(profile.get("TeamName", "")), "expires": str(profile.get("ExpirationDate", "")),
                                 "enterprise": everywhere, "devices": len(profile.get("ProvisionedDevices") or [])}
            if everywhere:
                rs.add("enterprise-profile", 12, "Enterprise profile: installs on every device without the App Store", result["profile"]["team"], "high")
        found = scan_texts(dict.fromkeys(texts))
        result.update(secrets=found["secrets"], embedded_urls=found["urls"], embedded_ips=found["ips"])
        score_texts(found, rs)
        jail = next((t for t in texts if any(p in t for p in JAILBREAK_PATHS)), "")
        if jail:
            result["code_hits"].append({"label": "Looks for a jailbreak", "match": jail[:120], "severity": "info"})
            rs.add("jailbreak-check", 0, "Looks for a jailbreak", jail[:120], "info", "code")
        for bad, what in MALWARE_PACKAGES.items():
            if result["bundle_id"] == bad or result["bundle_id"].startswith(bad + "."):
                result["malware_hits"].append({"name": result["bundle_id"], "description": what})
                rs.add("known-malware", 90, f"Known by name: {what}", result["bundle_id"], "critical", "malware")
        result["unread"] += app.unread
        if app.tricks:
            rs.add("archive-tricks", 15, "Archive built to mislead", "; ".join(app.tricks), "high")


def _privacy(info: Dict[str, Any], result: Dict[str, Any], rs: RiskScore) -> None:
    for key, (sev, what) in PRIVACY_KEYS.items():
        if key in info:
            result["privacy_keys"].append({"key": key, "desc": what, "usage": str(info[key]), "severity": sev})
            rs.add("privacy", _IOS_POINTS[sev], f"Asks for: {what}", str(info[key]), sev, "permission")
    present = {k["key"] for k in result["privacy_keys"]}
    if all(present & group for group in IOS_COMBINATION):
        rs.add("surveillance", 15, "Can follow a person: microphone, place at all times and contacts", "", "high", "combination")


def _judge_entitlements(have: Dict[str, Any], result: Dict[str, Any], rs: RiskScore) -> None:
    result["entitlements"] = sorted(map(str, have))
    for key, (sev, what) in RISKY_ENTITLEMENTS.items():
        if have.get(key) not in (None, False, [], ""):
            result["risky_entitlements"].append({"key": key, "desc": what, "severity": sev})
            rs.add("entitlement", {"critical": 25, "high": 12, "medium": 2}.get(sev, 0), f"Entitlement: {what}", key, sev)
