from .common import *  # noqa: F401,F403
from .apk import APKAnalyser
from .deps import plistlib_mod
from .models import AppFile
from .risk import RiskScore
from .ui import c




# ═══════════════════════════════════════════════════════════════════════════
#   IPA ANALYSER
# ═══════════════════════════════════════════════════════════════════════════

class IPAAnalyser:

    PRIVACY_KEYS: Dict[str, Tuple[str, str]] = {
        "NSMicrophoneUsageDescription":                ("critical", "Microphone access"),
        "NSCameraUsageDescription":                    ("high",     "Camera access"),
        "NSLocationAlwaysUsageDescription":            ("critical", "Location — always on"),
        "NSLocationWhenInUseUsageDescription":         ("medium",   "Location — when in use"),
        "NSLocationAlwaysAndWhenInUseUsageDescription":("critical", "Location — background"),
        "NSContactsUsageDescription":                  ("high",     "Contacts access"),
        "NSPhotoLibraryUsageDescription":              ("medium",   "Photo library access"),
        "NSMotionUsageDescription":                    ("medium",   "Motion/accelerometer"),
        "NSBluetoothAlwaysUsageDescription":           ("medium",   "Bluetooth access"),
        "NFCReaderUsageDescription":                   ("medium",   "NFC reader"),
        "NSHealthShareUsageDescription":               ("high",     "HealthKit data read"),
        "NSHealthUpdateUsageDescription":              ("high",     "HealthKit data write"),
        "NSFaceIDUsageDescription":                    ("medium",   "Face ID"),
        "NSUserTrackingUsageDescription":              ("high",     "Cross-app tracking (ATT)"),
        "NSLocalNetworkUsageDescription":              ("medium",   "Local network access"),
        "NSSpeechRecognitionUsageDescription":         ("high",     "Speech recognition"),
    }

    RISKY_ENTITLEMENTS: Dict[str, Tuple[str, str]] = {
        "com.apple.security.device.microphone":                ("critical", "Hardened runtime mic"),
        "com.apple.security.device.camera":                    ("high",     "Hardened runtime cam"),
        "com.apple.developer.icloud-services":                 ("medium",   "iCloud access"),
        "com.apple.developer.healthkit":                       ("high",     "HealthKit access"),
        "keychain-access-groups":                              ("medium",   "Keychain sharing"),
        "com.apple.security.cs.disable-library-validation":   ("high",     "Library validation off"),
        "com.apple.security.cs.allow-unsigned-executable-memory":
                                                               ("high",     "Unsigned exec memory"),
        "com.apple.private.security.no-sandbox":               ("critical", "Sandbox DISABLED"),
        "com.apple.private.tcc.allow":                         ("critical", "TCC bypass"),
        "task_for_pid-allow":                                  ("critical", "Debug any process"),
        "platform-application":                                ("critical", "Platform-level privileges"),
        "com.apple.private.icloud.account-identifier":         ("medium",   "Private iCloud access"),
        "com.apple.developer.kernel.increased-memory-limit":   ("low",      "Increased memory limit"),
    }

    # ── Public entry point ─────────────────────────────────────────────────
    def analyse(self, path: str) -> dict:
        result = self._blank_result(path)
        rs     = RiskScore()
        app    = AppFile(path)
        result.update(sha256=app.sha256, sha1=app.sha1, md5=app.md5,
                      size_mb=round(app.size / 1_000_000, 2),
                      size_bytes=app.size)

        if not app.open():
            result["error"] = "Not a valid ZIP/IPA file"
            return self._finalise(result, rs)

        with app:
            # Info.plist
            plist_path = next(
                (n for n in app.namelist()
                 if n.endswith("Info.plist") and "Payload/" in n), None)
            if plist_path:
                plist = self._parse_plist(app.read(plist_path))
                result["bundle_id"]   = plist.get("CFBundleIdentifier", "")
                result["bundle_name"] = plist.get("CFBundleDisplayName",
                                                   plist.get("CFBundleName", ""))
                result["version"]     = plist.get("CFBundleShortVersionString", "")
                result["min_ios"]     = plist.get("MinimumOSVersion", "")
                self._score_privacy_keys(plist, rs, result)

            # Entitlements
            for ep in app.find(r'\.entitlements$')[:3]:
                ent_data = self._parse_plist(app.read(ep))
                if isinstance(ent_data, dict):
                    result["entitlements"] = list(ent_data.keys())
                    for key, (sev, desc) in self.RISKY_ENTITLEMENTS.items():
                        if key in ent_data:
                            result["risky_entitlements"].append(
                                {"key": key, "desc": desc, "severity": sev})
                            pts = {"critical": 45, "high": 25, "medium": 12}.get(sev, 8)
                            rs.add(pts, f"Entitlement: {desc}", key[:60], sev,
                                   tag="entitlement")
                break

            # Frameworks & dylibs
            frameworks = [n for n in app.namelist()
                          if ".framework/" in n and n.endswith("/")]
            dylibs     = app.find(r'\.dylib$')
            result["frameworks"] = list({Path(n).parent.name for n in frameworks})[:30]
            result["dylibs"]     = dylibs

            for lib in dylibs:
                lib_name = Path(lib).stem.lower()
                for sig, (sev, desc) in SUSPICIOUS_LIBS.items():
                    if sig in lib_name:
                        result["suspicious_libs"].append(
                            {"lib": lib, "reason": desc, "severity": sev})
                        pts = {"critical": 50, "high": 30}.get(sev, 20)
                        rs.add(pts, f"Suspicious dylib: {Path(lib).name}",
                               desc, sev, tag="native_lib")

            # Binary strings
            binary_text = self._extract_binary_strings(app)
            secrets, str_hits, urls, ips = self._scan_strings(binary_text)
            result.update(secrets=secrets, strings_hits=str_hits,
                          embedded_urls=urls[:60], embedded_ips=ips[:40])
            APKAnalyser._score_strings(secrets, str_hits, ips, urls, rs)

            # Architecture
            result["architectures"] = self._detect_architectures(app)

            # Known malware bundle IDs
            bid = result.get("bundle_id", "")
            for bad, (sev, desc) in MALWARE_PACKAGES.items():
                if bid and (bid == bad or bid.startswith(bad + ".")):
                    rs.add(90, f"KNOWN MALWARE: {desc}", bid, "critical",
                           tag="malware")
                    result["malware_hits"].append(
                        {"package": bad, "description": desc})

            # Provisioning profile
            prov = next((n for n in app.namelist()
                         if n.endswith(".mobileprovision")), None)
            if prov:
                result["certificate"] = {"found": True,
                                         "type": "Mobile Provisioning",
                                         "name": Path(prov).name}
            else:
                rs.add(10, "No provisioning profile found", "", "medium")

        return self._finalise(result, rs)

    # ── Blank result ───────────────────────────────────────────────────────
    @staticmethod
    def _blank_result(path: str) -> dict:
        return dict(
            file="", path=path, type="IPA",
            sha256="", sha1="", md5="", size_mb=0, size_bytes=0,
            bundle_id="", bundle_name="", version="", min_ios="",
            privacy_keys=[], entitlements=[], risky_entitlements=[],
            strings_hits=[], secrets=[], embedded_urls=[], embedded_ips=[],
            frameworks=[], dylibs=[], suspicious_libs=[], certificate={},
            architectures=[], malware_hits=[],
            risk_score=0, verdict="UNKNOWN", findings=[],
        )

    @staticmethod
    def _finalise(result: dict, rs: RiskScore) -> dict:
        result["file"]       = Path(result["path"]).name
        result["risk_score"] = rs.score
        result["verdict"]    = rs.verdict
        result["findings"]   = rs.findings
        result["_rs"]        = rs
        return result

    def _score_privacy_keys(self, plist: dict, rs: RiskScore, result: dict):
        priv = []
        for key, (sev, desc) in self.PRIVACY_KEYS.items():
            if key in plist:
                usage_str = str(plist[key])[:100]
                priv.append({"key": key, "desc": desc, "usage": usage_str})
                pts = {"critical": 25, "high": 15, "medium": 8}.get(sev, 5)
                rs.add(pts, f"Privacy: {desc}", usage_str[:40], sev,
                       tag="privacy")
        result["privacy_keys"] = priv

        # iOS stalkerware combos
        keys_present = {k for k in self.PRIVACY_KEYS if k in plist}
        if {"NSMicrophoneUsageDescription",
            "NSLocationAlwaysUsageDescription",
            "NSContactsUsageDescription"}.issubset(keys_present):
            rs.add(60, "iOS STALKERWARE COMBO: Mic+Location+Contacts",
                   "Surveillance profile", "critical", tag="stalkerware")

    def _parse_plist(self, data: bytes) -> dict:
        if not data: return {}
        if plistlib_mod:
            try:
                return plistlib_mod.loads(data)
            except Exception:
                pass
        try:
            import plistlib
            return plistlib.loads(data)
        except Exception:
            pass
        # XML fallback
        try:
            root = ET.fromstring(data.decode("utf-8", "ignore"))
            return self._plist_xml_to_dict(root.find("dict"))
        except Exception:
            return {}

    def _plist_xml_to_dict(self, node) -> dict:
        if node is None: return {}
        result, children, i = {}, list(node), 0
        while i < len(children) - 1:
            key      = children[i].text or ""
            val_node = children[i + 1]
            tag      = val_node.tag
            if tag == "string":    val = val_node.text or ""
            elif tag == "true":    val = True
            elif tag == "false":   val = False
            elif tag == "integer": val = int(val_node.text or 0)
            elif tag == "dict":    val = self._plist_xml_to_dict(val_node)
            elif tag == "array":   val = [c.text for c in val_node]
            else:                  val = val_node.text or ""
            result[key] = val
            i += 2
        return result

    def _extract_binary_strings(self, app: AppFile) -> str:
        texts = []
        # Main binary
        for name in app.namelist():
            if "Payload/" in name and not Path(name).suffix:
                raw = app.read(name, maxsize=6 * 1024 * 1024)
                if raw and len(raw) > 1000:
                    strs = re.findall(rb'[ -~]{7,}', raw)
                    texts.append("\n".join(
                        s.decode("ascii", "ignore") for s in strs[:10000]))
                    break
        # Frameworks
        for fw in app.find(r'\.framework/[^/]+$')[:5]:
            raw = app.read(fw, maxsize=2 * 1024 * 1024)
            if raw and len(raw) > 500:
                strs = re.findall(rb'[ -~]{7,}', raw)
                texts.append("\n".join(
                    s.decode("ascii", "ignore") for s in strs[:4000]))
        return "\n".join(texts)

    @staticmethod
    def _scan_strings(text: str):
        secrets, hits, urls, ips = [], [], [], []
        seen_s = set()
        seen_h = set()
        for pat, label, sev in SECRET_PATTERNS:
            try:
                for m in re.finditer(pat, text):
                    val = m.group(0)
                    k   = label + val[:20]
                    if k not in seen_s:
                        seen_s.add(k)
                        secrets.append({"label": label,
                                        "value": val[:80],
                                        "severity": sev})
            except re.error:
                pass
        for pat, label, sev in SUSPICIOUS_STRINGS:
            try:
                m = re.search(pat, text, re.I)
                if m and label not in seen_h:
                    seen_h.add(label)
                    hits.append({"label": label,
                                 "match": m.group(0)[:80],
                                 "severity": sev})
            except re.error:
                pass
        for m in re.finditer(r'https?://[^\s\'"<>]{10,}', text):
            urls.append(m.group(0)[:150])
        for m in re.finditer(r'\b(\d{1,3}\.){3}\d{1,3}\b', text):
            ip = m.group(0)
            if ip not in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
                ips.append(ip)
        return secrets, hits, list(dict.fromkeys(urls)), list(dict.fromkeys(ips))

    @staticmethod
    def _detect_architectures(app: AppFile) -> list:
        arches = []
        for name in app.namelist():
            if "Payload/" in name and not Path(name).suffix:
                raw = app.read(name, maxsize=8)
                if not raw or len(raw) < 4:
                    break
                # Mach-O magic numbers
                magic = struct.unpack("<I", raw[:4])[0]
                FAT_MAGIC  = 0xBEBAFECA
                MACHO_64   = 0xFEEDFACF
                MACHO_32   = 0xFEEDFACE
                if magic == FAT_MAGIC:
                    arches.append("Universal Binary (FAT)")
                elif magic == MACHO_64:
                    arches.append("arm64")
                elif magic == MACHO_32:
                    arches.append("armv7")
                break
        return arches
