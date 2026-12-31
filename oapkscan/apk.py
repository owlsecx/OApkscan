"""Android apps: .apk, .aab and bundles of APKs (.xapk, .apks, .apkm)."""

from __future__ import annotations

import os
import re
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .binxml import XmlError, parse_any, string_pool
from .certs import main_certificate, signatures
from .common import (AD_TRACKING_SDKS, CODE_RULES, COMBINATIONS, DANGEROUS_INTENTS, DANGEROUS_PERMISSIONS, MALWARE_CLASSES, MALWARE_PACKAGES,
                     PACKER_LIBS, ROOT_PATHS, SUSPICIOUS_LIBS)
from .dex import Dex, DexError
from .models import AppFile, NotAnApp
from .risk import RiskScore
from .strings_scan import scan_texts, score_texts
from .util import entropy, text_runs

_POINTS = {"critical": 5, "high": 3, "medium": 1, "low": 0}
_COMPONENTS = {"activity": "activities", "activity-alias": "activities", "service": "services", "receiver": "receivers", "provider": "providers"}


def blank_manifest() -> Dict[str, Any]:
    return {"package": "", "versionName": "", "versionCode": "", "minSdkVersion": "", "targetSdkVersion": "", "uses_permissions": [],
            "declared_permissions": [], "activities": [], "services": [], "receivers": [], "providers": [], "debuggable": False,
            "allowBackup": "", "cleartext": "", "intent_filters": [], "deep_links": [], "exported_components": [],
            "launcher": False, "bound": [], "application": "", "split": ""}


def read_manifest(root: ET.Element) -> Dict[str, Any]:
    m = blank_manifest()
    m["package"], m["split"] = root.get("package", ""), root.get("split", "")
    m["versionName"], m["versionCode"] = root.get("versionName", ""), root.get("versionCode", "")
    full = lambda name: m["package"] + name if name.startswith(".") else f"{m['package']}.{name}" if name and "." not in name else name
    unique = lambda items: list(dict.fromkeys(x for x in items if x))
    for sdk in root.iter("uses-sdk"):
        m["minSdkVersion"] = sdk.get("minSdkVersion", "") or m["minSdkVersion"]
        m["targetSdkVersion"] = sdk.get("targetSdkVersion", "") or m["targetSdkVersion"]
    m["uses_permissions"] = unique(p.get("name", "") for tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m") for p in root.iter(tag))
    m["declared_permissions"] = unique(p.get("name", "") for p in root.iter("permission"))
    app = root.find("application")
    if app is None:
        return m
    m["debuggable"] = app.get("debuggable") in ("true", "-1", "0xffffffff")
    m["allowBackup"], m["cleartext"], m["application"] = app.get("allowBackup", ""), app.get("usesCleartextTraffic", ""), full(app.get("name", ""))
    for el in app:
        kind = _COMPONENTS.get(el.tag)
        if not kind:
            continue
        name = full(el.get("targetActivity") or el.get("name", "")) if el.tag == "activity-alias" else full(el.get("name", ""))
        m[kind].append(name)
        guard = el.get("permission", "")
        if guard:
            m["bound"].append(guard)
        filters = el.findall("intent-filter")
        actions = [a.get("name", "") for f in filters for a in f.findall("action")]
        m["intent_filters"] += actions
        launcher = any("android.intent.category.LAUNCHER" in (c.get("name", ""), ) for f in filters for c in f.findall("category")) and "android.intent.action.MAIN" in actions
        m["launcher"] = m["launcher"] or launcher and el.get("enabled", "true") != "false"
        for f in filters:
            for d in f.findall("data"):
                if d.get("scheme"):
                    m["deep_links"].append(f"{d.get('scheme')}://{d.get('host', '…')}")
        # before Android 12 a component with a filter is open to others unless it says no
        if (el.get("exported") == "true" or not el.get("exported") and filters) and not guard and not launcher:
            m["exported_components"].append({"type": el.tag, "name": name})
    for key in ("activities", "services", "receivers", "providers", "intent_filters", "deep_links", "bound"):
        m[key] = unique(m[key])
    return m


class Parts:
    """What all files of one app hold together"""

    def __init__(self) -> None:
        self.manifest = blank_manifest()
        self.dex_files: List[str] = []
        self.dex_total = 0
        self.classes: Set[str] = set()
        self.types: Set[str] = set()
        self.methods: Set[Tuple[str, str]] = set()
        self.texts: List[str] = []
        self.libs: List[str] = []
        self.bad_dex: List[str] = []
        self.network: Dict[str, Any] = {}
        self.assets: List[Dict[str, Any]] = []
        self.unread: List[str] = []
        self.tricks: List[str] = []
        self.names: List[str] = []


def _collect(app: AppFile, p: Parts, prefix: str = "") -> bool:
    """Reads one archive into the parts; False if it has no manifest."""
    raw_name = next((n for n in ("AndroidManifest.xml", "base/manifest/AndroidManifest.xml") if n in app.namelist()), "")
    raw = app.read(raw_name) if raw_name else b""
    if raw:
        try:
            m = read_manifest(parse_any(raw))
        except XmlError as e:
            raise NotAnApp(f"the manifest cannot be read: {e}") from e
        if not p.manifest["package"] or not m["split"]:
            older, p.manifest = p.manifest, m
            m = older
        for key in ("uses_permissions", "activities", "services", "receivers", "providers", "intent_filters", "deep_links", "exported_components", "bound"):
            p.manifest[key] += [x for x in m[key] if x not in p.manifest[key]]
        p.manifest["launcher"] = p.manifest["launcher"] or m["launcher"]
    for name in app.find(r"\.dex$"):
        data = app.read(name)
        if not data:
            continue
        p.dex_total += 1
        try:
            dex = Dex(data)
        except DexError as e:
            p.bad_dex.append(f"{prefix}{name}: {e}, entropy {entropy(data[:1 << 20]):.2f}")
            p.texts += text_runs(data)
            continue
        if "/" not in name or name.startswith("base/dex/"):
            p.dex_files.append(prefix + name)
            p.classes |= dex.classes
        else:
            p.tricks.append(f"program code beside the main code: {prefix}{name}")
        if dex.cut:
            p.unread.append(f"{prefix}{name}: cut off")
        p.types |= dex.types
        p.methods |= dex.methods
        p.texts += dex.strings
    for name in app.namelist():
        low = name.lower()
        if low.endswith(".dex") or name == raw_name:
            continue
        if low.endswith(".so"):
            p.libs.append(prefix + name)
            p.texts += text_runs(app.read(name))
        elif low.endswith("resources.arsc"):
            data = app.read(name)
            if len(data) > 24:
                try:
                    p.texts += string_pool(data, 12)
                except (ValueError, IndexError):
                    p.unread.append(f"{prefix}{name}: not readable")
        elif low.endswith("resources.pb"):
            p.texts += text_runs(app.read(name))
        elif low.endswith(".xml") and (low.startswith("res/") or "/res/" in low):
            _xml(app.read(name), prefix + name, p)
        elif "assets/" in low or low.startswith("res/raw"):
            data = app.read(name)
            head = data[:4]
            if head[:4] == b"dex\n" or head == b"PK\x03\x04" and b"classes.dex" in data:
                p.tricks.append(f"program code hidden among the data: {prefix}{name}")
            value = entropy(data[:1 << 20]) if len(data) > 4096 else 0.0
            if value > 7.9 and not head.startswith((b"PK", b"\x89PNG", b"\xff\xd8", b"\x1f\x8b", b"OggS", b"ID3", b"RIFF", b"wOF", b"\x00\x00\x00", b"BZh", b"\xfd7zX", b"\x28\xb5\x2f\xfd")):
                p.assets.append({"file": prefix + name, "entropy": round(value, 3)})
            p.texts += text_runs(data[:4 * 1024 * 1024])
    p.names += app.namelist()
    p.unread += [prefix + x for x in app.unread]
    p.tricks += [prefix + x for x in app.tricks]
    return bool(raw)


def _xml(data: bytes, name: str, p: Parts) -> None:
    try:
        root = parse_any(data)
    except XmlError:
        return
    if root.tag != "network-security-config":
        return
    p.network["file"] = name
    p.network["cleartext_permitted"] = [d.text or "" for c in root.iter("domain-config") if c.get("cleartextTrafficPermitted") == "true" for d in c.findall("domain")] \
        + (["*"] if any(c.get("cleartextTrafficPermitted") == "true" for c in root.iter("base-config")) else [])
    p.network["trusts_user_cas"] = any(c.get("src") == "user" for part in ("base-config", "domain-config") for b in root.iter(part) for c in b.iter("certificates"))
    p.network["cert_pinning"] = next(root.iter("pin-set"), None) is not None


def analyse_apk(path: str, result: Dict[str, Any], rs: RiskScore) -> None:
    """Raises NotAnApp if there is nothing to judge."""
    p = Parts()
    signed = path
    with AppFile(path) as app, tempfile.TemporaryDirectory(prefix="oapkscan_") as tmp:
        found = _collect(app, p)
        if not found:                           # a bundle holds the app as further archives
            p = Parts()
            inner = app.find(r"\.apk$")
            for i, name in enumerate(inner):
                part = os.path.join(tmp, f"{i}.apk")
                Path(part).write_bytes(app.read(name))
                try:
                    with AppFile(part) as sub:
                        if _collect(sub, p, name + "!"):
                            found = True
                            if not p.manifest["split"] and (signed == path or "base" in name):
                                signed = part
                except NotAnApp as e:
                    p.unread.append(f"{name}: {e}")
            p.unread += app.unread
            result["contains"] = inner
        if not found:
            raise NotAnApp("no AndroidManifest.xml in it, so it is no Android app")
        signing = signatures(signed, _jar_signatures(signed))
    m = p.manifest
    result.update(manifest=m, package_name=m["package"], version_name=m["versionName"], version_code=m["versionCode"],
                  min_sdk=m["minSdkVersion"], target_sdk=m["targetSdkVersion"], permissions=m["uses_permissions"],
                  activities=m["activities"], services=m["services"], receivers=m["receivers"], providers=m["providers"],
                  exported_comps=m["exported_components"], deep_links=m["deep_links"], dex_files=p.dex_files,
                  native_libs=p.libs, network_config=p.network, unread=p.unread, signing=signing, high_entropy_assets=p.assets)
    for check in (_malware, _permissions, _behaviour, _manifest, _signature, _packing, _sdks):
        check(p, result, rs)
    found_texts = scan_texts(dict.fromkeys(p.texts))
    result.update(secrets=found_texts["secrets"], embedded_urls=found_texts["urls"], embedded_ips=found_texts["ips"])
    score_texts(found_texts, rs)
    if p.tricks:
        rs.add("archive-tricks", 15, "Archive built to mislead", "; ".join(p.tricks), "high")


def _jar_signatures(path: str) -> List[Tuple[str, bytes]]:
    with AppFile(path) as app:
        return [(n, app.read(n)) for n in app.find(r"^META-INF/[^/]+\.(RSA|DSA|EC)$")]


def _malware(p: Parts, result: Dict[str, Any], rs: RiskScore) -> None:
    for names, table in (({result["package_name"]}, MALWARE_PACKAGES), (p.classes, MALWARE_CLASSES)):
        for bad, what in table.items():
            hit = next((n for n in names if n == bad or n.startswith(bad + ".")), "")
            if not hit or any(h["description"] == what for h in result["malware_hits"]):
                continue
            result["malware_hits"].append({"name": hit, "description": what})
            rs.add("known-malware", 90, f"Known by name: {what}", hit, "critical", "malware")


def _permissions(p: Parts, result: Dict[str, Any], rs: RiskScore) -> None:
    have = set(result["permissions"]) | set(p.manifest["bound"])
    for perm in sorted(have):
        if perm in DANGEROUS_PERMISSIONS:
            sev, what = DANGEROUS_PERMISSIONS[perm]
            result["dangerous_perms"].append({"permission": perm, "severity": sev, "description": what})
            rs.add("permission", _POINTS[sev], f"Permission: {perm.rsplit('.', 1)[-1]}", what, sev, "permission")
    short = {x.rsplit(".", 1)[-1] for x in have}
    for rule, groups, points, label, sev in COMBINATIONS:
        hits = [next((x for x in group if x in short), "") for group in groups]
        if all(hits):
            rs.add(rule, points, label, " + ".join(hits), sev, "combination")


def _behaviour(p: Parts, result: Dict[str, Any], rs: RiskScore) -> None:
    """By the methods the code refers to, not by words somewhere in it"""
    for rule, classes, methods, points, label, sev in CODE_RULES:
        hit = next((f"{c}.{n}" for c, n in p.methods if (not classes or c in classes) and (not methods or n in methods)), "")
        if hit:
            result["code_hits"].append({"label": label, "match": hit, "severity": sev})
            rs.add(rule, points, label, hit, sev, "code")
    root = next((t for t in p.texts if any(r in t for r in ROOT_PATHS)), "")
    if root:
        result["code_hits"].append({"label": "Looks for root rights", "match": root[:120], "severity": "medium"})
        rs.add("root-paths", 3, "Looks for root rights", root[:120], "medium", "code")
    for lib in dict.fromkeys(Path(x).name for x in p.libs):
        stem = re.sub(r"\.so$", "", lib.lower())
        for sig, (sev, what) in SUSPICIOUS_LIBS.items():
            if stem == sig or re.match(re.escape(sig) + r"[-_.\d]", stem):
                result["suspicious_libs"].append({"lib": lib, "reason": what, "severity": sev})
                rs.add("suspicious-library", 25 if sev == "critical" else 12, f"Library: {lib}", what, sev)


def _manifest(p: Parts, result: Dict[str, Any], rs: RiskScore) -> None:
    m = p.manifest
    if m["debuggable"]:
        rs.add("debuggable", 10, "App can be debugged", "Everybody with the device in hand can read its data (android:debuggable)", "high")
    if m["allowBackup"] == "true":
        rs.add("backup", 1, "Data can be copied by a backup", "android:allowBackup=true", "low")
    open_to = p.network.get("cleartext_permitted")
    if open_to or m["cleartext"] == "true":
        rs.add("cleartext", 3, "Allows connections without encryption", ", ".join(open_to or []).replace("*", "everywhere") or "everywhere (usesCleartextTraffic)", "medium")
    if p.network.get("trusts_user_cas"):
        rs.add("user-ca", 5, "Trusts certificates the user installed", p.network["file"], "medium")
    if m["exported_components"]:
        n = len(m["exported_components"])
        rs.add("exported", 3 if n > 5 else 1, f"{n} component(s) open to other apps without a permission", ", ".join(e["name"] for e in m["exported_components"][:5]), "low", "component")
    for action in m["intent_filters"]:
        if action in DANGEROUS_INTENTS:
            sev, what = DANGEROUS_INTENTS[action]
            result["dangerous_intents"].append({"action": action, "desc": what})
            rs.add("intent", _POINTS[sev], f"Reacts to: {action.rsplit('.', 1)[-1]}", what, sev, "component")
    if m["activities"] and not m["launcher"] and not m["split"] and result["dangerous_perms"]:
        rs.add("hidden-icon", 10, "Has no icon to start it", "An app that asks for rights but shows no icon may want to stay unseen", "medium")
    try:
        level = int(m["minSdkVersion"] or 1)
    except ValueError:
        return
    if level < 24:
        result["old_android"] = level
        rs.add("old-android", 1, f"Runs on Android versions without security updates (API {level})", "minSdkVersion", "low")


def _signature(p: Parts, result: Dict[str, Any], rs: RiskScore) -> None:
    signing = result["signing"]
    if not any(signing["schemes"].values()):
        rs.add("unsigned", 10, "Not signed", "Android installs no app without a signature" if not result["path"].lower().endswith(".aab") else "The store signs the finished app", "medium" if not result["path"].lower().endswith(".aab") else "info")
        if result["path"].lower().endswith(".aab"):
            rs.findings[-1]["points"] = 0
        return
    cert = main_certificate(signing)
    result["certificate"] = cert or {}
    if not cert:
        rs.add("unreadable-signature", 10, "Signature cannot be read", "; ".join(signing["unread"]), "high")
        return
    if "CN=Android Debug" in cert["subject"]:
        rs.add("debug-certificate", 8, "Signed with the debug key", "A test build; such keys are on every developer's computer", "high")
    only_v1 = not (signing["schemes"]["v2_apk"] or signing["schemes"]["v3_apk"])
    if only_v1:
        rs.add("janus", 3, "Only signed the old way (v1)", "On Android 5.0 to 8.0 code can be put in front without breaking it (CVE-2017-13156)", "medium")
    if cert["sig_algo"] in ("md5", "sha1"):
        rs.add("weak-digest", 2, f"Certificate made with {cert['sig_algo'].upper()}", "", "low")


def _packing(p: Parts, result: Dict[str, Any], rs: RiskScore) -> None:
    info: Dict[str, Any] = {"packer": None, "indicators": [], "short_names": 0.0}
    for name in p.names:
        base = name.lower().rsplit("/", 1)[-1]
        for sig, packer in PACKER_LIBS.items():
            if re.sub(r"\.so$", "", base) == sig or base.startswith((sig + ".", sig + "_", sig + "-")):
                info["packer"] = packer
    if info["packer"]:
        rs.add("packer", 20, f"Packed with {info['packer']}", "The real code is only unpacked on the device, so it could not be judged here", "high")
    if p.bad_dex:
        info["indicators"] += p.bad_dex
        rs.add("broken-dex", 20, "Code file is encrypted or damaged", "; ".join(p.bad_dex), "high")
    m = p.manifest
    named = [n for n in [m["application"], *m["activities"], *m["services"], *m["receivers"]] if n]
    missing = [n for n in dict.fromkeys(named) if n not in p.classes]
    if named and p.dex_files and not result.get("contains") and len(missing) * 2 > len(set(named)):
        info["indicators"].append(f"{len(missing)} of {len(set(named))} components are not in the code")
        rs.add("missing-classes", 20, "Most of its components are missing in the code", ", ".join(missing[:5]) + " — they are loaded from elsewhere", "high")
    if p.dex_total == 0 and named:
        info["indicators"].append("no code file at all")
    own = [c.rsplit(".", 1)[-1] for c in p.classes if not c.startswith(("android", "java", "kotlin"))]
    if len(own) >= 100:
        info["short_names"] = round(sum(len(n) <= 2 for n in own) / len(own), 2)
        if info["short_names"] > 0.3:
            info["indicators"].append(f"{info['short_names']:.0%} of the class names were shortened (usual for released apps)")
    result["obfuscation"] = info
    if p.assets:
        rs.add("encrypted-assets", 3, f"{len(p.assets)} data file(s) look encrypted", ", ".join(a["file"] for a in p.assets[:5]), "low")


def _sdks(p: Parts, result: Dict[str, Any], rs: RiskScore) -> None:
    result["ad_sdks"] = [name for pkg, name in AD_TRACKING_SDKS.items() if any(c.startswith(pkg + ".") for c in p.classes)]
    n = len(result["ad_sdks"])
    if n:
        rs.add("tracking", 5 if n >= 5 else 0, f"{n} advertising or tracking SDK(s)", ", ".join(result["ad_sdks"]), "medium" if n >= 5 else "info")
