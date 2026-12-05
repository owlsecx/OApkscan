from .common import *  # noqa: F401,F403
from .analysis import build_permission_heatmap, detect_signing_scheme, extract_cert_fingerprints
from .deps import androguard_mod, crypto_mod
from .models import AppFile
from .risk import RiskScore
from .util import _entropy




# ═══════════════════════════════════════════════════════════════════════════
#   APK ANALYSER
# ═══════════════════════════════════════════════════════════════════════════

class APKAnalyser:

    # ── Public entry point ─────────────────────────────────────────────────
    def analyse(self, path: str) -> dict:
        result = self._blank_result(path, "APK")
        rs     = RiskScore()
        app    = AppFile(path)
        result.update(sha256=app.sha256, sha1=app.sha1, md5=app.md5,
                      size_mb=round(app.size / 1_000_000, 2),
                      size_bytes=app.size)

        if not app.open():
            result["error"] = "Not a valid ZIP/APK file"
            return self._finalise(result, rs)

        with app:
            # Manifest
            manifest = self._parse_manifest(app)
            result.update(
                manifest       = manifest,
                package_name   = manifest.get("package", ""),
                version_name   = manifest.get("versionName", ""),
                version_code   = manifest.get("versionCode", ""),
                min_sdk        = manifest.get("minSdkVersion", ""),
                target_sdk     = manifest.get("targetSdkVersion", ""),
                permissions    = manifest.get("uses_permissions", []),
                activities     = manifest.get("activities", []),
                services       = manifest.get("services", []),
                receivers      = manifest.get("receivers", []),
                providers      = manifest.get("providers", []),
                declared_perms = manifest.get("declared_permissions", []),
                intent_filters = manifest.get("intent_filters", []),
                deep_links     = manifest.get("deep_links", []),
                exported_comps = manifest.get("exported_components", []),
            )

            self._score_permissions(result["permissions"], rs, result)
            self._score_manifest(manifest, rs)
            self._score_sdk(result["min_sdk"], result["target_sdk"], rs, result)
            self._check_malware_packages(result["package_name"], rs, result)
            self._check_intent_filters(manifest, rs, result)
            self._check_network_config(app, rs, result)

            # DEX files
            dex_files = app.find(r'\.dex$')
            result["dex_files"] = dex_files
            if len(dex_files) > 3:
                rs.add(15, f"Multi-DEX app ({len(dex_files)} DEX files)",
                       "May indicate packer / plugin framework", "medium")

            # Entropy analysis
            entropy_info = self._analyse_entropy(app, dex_files)
            result["entropy"] = entropy_info

            # Cert fingerprints + signing scheme + permission heatmap
            try:
                result["cert_fingerprints"] = extract_cert_fingerprints(app)
                result["signing_scheme"] = detect_signing_scheme(app)
                result["permission_heatmap"] = build_permission_heatmap(
                    result.get("permissions", []))
                if result["permission_heatmap"].get("stalkerware_combo"):
                    rs.add(25, "Stalkerware permission combo",
                           "mic + location + SMS/contacts together", "critical",
                           tag="stalkerware")
                scheme = result["signing_scheme"]
                if not scheme.get("v1_jar") and not scheme.get("v2_apk"):
                    rs.add(10, "No detectable APK signature",
                           "Unsigned or unusual signing layout", "high")
            except Exception as e:
                _log.debug("cert/heatmap: %s", e)
            if entropy_info.get("high_entropy_dex"):
                rs.add(25, "High-entropy DEX — possibly packed/encrypted",
                       f"entropy={entropy_info['max_dex_entropy']:.2f}", "high")

            # Native libraries
            libs     = app.find(r'lib/.*\.so$')
            result["native_libs"] = libs
            sus_libs = self._check_native_libs(libs, app, rs)
            result["suspicious_libs"] = sus_libs

            # String scanning
            all_text = self._extract_all_strings(app)
            secrets, str_hits, urls, ips = self._scan_strings(all_text)
            result.update(secrets=secrets, strings_hits=str_hits,
                          embedded_urls=urls[:60], embedded_ips=ips[:40])
            self._score_strings(secrets, str_hits, ips, urls, rs)

            # Ad / tracking SDKs
            ad_sdks = self._detect_ad_sdks(app)
            result["ad_sdks"] = ad_sdks
            self._score_ad_sdks(ad_sdks, rs)

            # Obfuscation
            obf = self._check_obfuscation(app, dex_files)
            result["obfuscation"] = obf
            if obf.get("likely_obfuscated"):
                rs.add(20, "Code obfuscation detected",
                       obf.get("reason", ""), "high")

            # Certificate
            cert = self._extract_certificate(app)
            result["certificate"] = cert
            self._score_certificate(cert, rs)

        return self._finalise(result, rs)

    # ── Blank result template ──────────────────────────────────────────────
    @staticmethod
    def _blank_result(path: str, typ: str) -> dict:
        return dict(
            file="", path=path, type=typ, sha256="", sha1="", md5="",
            size_mb=0, size_bytes=0, manifest={},
            permissions=[], dangerous_perms=[], activities=[],
            services=[], receivers=[], providers=[], declared_perms=[],
            package_name="", version_name="", version_code="",
            min_sdk="", target_sdk="", sdk_cves=[],
            strings_hits=[], secrets=[], malware_hits=[],
            native_libs=[], suspicious_libs=[], ad_sdks=[],
            dex_files=[], obfuscation={}, certificate={},
            embedded_urls=[], embedded_ips=[],
            intent_filters=[], deep_links=[], exported_comps=[],
            entropy={}, network_config={},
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

    # ── Manifest parsing ───────────────────────────────────────────────────
    def _parse_manifest(self, app: AppFile) -> dict:
        manifest = dict(
            package="", versionName="", versionCode="",
            minSdkVersion="", targetSdkVersion="",
            uses_permissions=[], activities=[], services=[],
            receivers=[], providers=[], declared_permissions=[],
            debuggable=False, allowBackup=None, networkSecurityConfig=False,
            intent_filters=[], deep_links=[], exported_components=[],
        )
        raw = app.read("AndroidManifest.xml")
        if not raw:
            return manifest

        text = self._decode_binary_xml(raw) or raw.decode("utf-8", errors="ignore")
        try:
            root = ET.fromstring(text)
            return self._parse_manifest_xml(root, manifest)
        except ET.ParseError:
            return self._parse_manifest_regex(text, raw, manifest)

    def _parse_manifest_xml(self, root: ET.Element, manifest: dict) -> dict:
        NS = "http://schemas.android.com/apk/res/android"

        def _a(el, name):
            return el.get(f"{{{NS}}}{name}", el.get(name, ""))

        manifest["package"]     = root.get("package", "")
        manifest["versionName"] = _a(root, "versionName")
        manifest["versionCode"] = _a(root, "versionCode")

        for sdk in root.iter("uses-sdk"):
            manifest["minSdkVersion"]    = _a(sdk, "minSdkVersion")
            manifest["targetSdkVersion"] = _a(sdk, "targetSdkVersion")

        perms = []
        for p in root.iter("uses-permission"):
            name = _a(p, "name")
            if name and name not in perms:
                perms.append(name)
        manifest["uses_permissions"] = perms

        decl = []
        for p in root.iter("permission"):
            name = _a(p, "name")
            if name: decl.append(name)
        manifest["declared_permissions"] = decl

        app_el = root.find("application")
        if app_el is not None:
            manifest["debuggable"]            = _a(app_el, "debuggable") == "true"
            manifest["allowBackup"]           = _a(app_el, "allowBackup")
            manifest["networkSecurityConfig"] = bool(_a(app_el, "networkSecurityConfig"))

            comp_map = {
                "activity": "activities",
                "service":  "services",
                "receiver": "receivers",
                "provider": "providers",
            }
            for tag, key in comp_map.items():
                comps = []
                for el in app_el.findall(tag):
                    name = _a(el, "name")
                    if name: comps.append(name)
                    exported = _a(el, "exported")
                    if exported == "true":
                        manifest["exported_components"].append(
                            {"type": tag, "name": name})
                    # Intent filters
                    for fi in el.findall("intent-filter"):
                        for act in fi.findall("action"):
                            action = _a(act, "name")
                            if action:
                                manifest["intent_filters"].append(action)
                        for data in fi.findall("data"):
                            scheme = _a(data, "scheme")
                            host   = _a(data, "host")
                            if scheme and host:
                                manifest["deep_links"].append(f"{scheme}://{host}")
                            elif scheme:
                                manifest["deep_links"].append(f"{scheme}://…")
                manifest[key] = comps

        manifest["intent_filters"] = list(dict.fromkeys(manifest["intent_filters"]))
        manifest["deep_links"]     = list(dict.fromkeys(manifest["deep_links"]))
        return manifest

    def _decode_binary_xml(self, data: bytes) -> Optional[str]:
        if not androguard_mod:
            return None
        try:
            from androguard.core.bytecodes.axml import AXMLPrinter
            return AXMLPrinter(data).get_xml_obj().toprettyxml()
        except Exception:
            return None

    @staticmethod
    def _parse_manifest_regex(text: str, raw: bytes, manifest: dict) -> dict:
        # Regex fallback for binary manifests without androguard
        pkg_m = re.search(rb'([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){2,})', raw)
        if pkg_m:
            candidate = pkg_m.group(1).decode("utf-8", "ignore")
            if len(candidate) < 120:
                manifest["package"] = candidate
        seen = set()
        for m in re.finditer(r'android\.permission\.\w+', text):
            perm = m.group(0)
            if perm not in seen:
                seen.add(perm)
                manifest["uses_permissions"].append(perm)
        manifest["debuggable"] = bool(re.search(r'debuggable\s*=\s*["\']true["\']', text, re.I))
        return manifest

    # ── Permission scoring ─────────────────────────────────────────────────
    def _score_permissions(self, perms: list, rs: RiskScore, result: dict):
        dangerous = []
        for perm in perms:
            if perm in DANGEROUS_PERMISSIONS:
                sev, desc = DANGEROUS_PERMISSIONS[perm]
                dangerous.append({"permission": perm, "severity": sev, "description": desc})
                pts   = {"critical": 30, "high": 20, "medium": 10, "low": 3}.get(sev, 5)
                short = perm.replace("android.permission.", "")
                rs.add(pts, f"Permission: {short}", desc, sev, tag="permission")
        result["dangerous_perms"] = dangerous

        # ── Stalkerware permission combos ──────────────────────────────────
        combos = [
            (["android.permission.RECORD_AUDIO",
              "android.permission.READ_CONTACTS",
              "android.permission.READ_SMS"],
             70, "STALKERWARE COMBO: Mic+Contacts+SMS", "critical"),
            (["android.permission.ACCESS_BACKGROUND_LOCATION",
              "android.permission.READ_CONTACTS",
              "android.permission.RECORD_AUDIO"],
             65, "STALKERWARE COMBO: BG Location+Contacts+Mic", "critical"),
            (["android.permission.BIND_ACCESSIBILITY_SERVICE",
              "android.permission.INTERNET"],
             55, "STALKERWARE COMBO: Accessibility+Internet (exfil)", "critical"),
            (["android.permission.PROCESS_OUTGOING_CALLS",
              "android.permission.RECORD_AUDIO"],
             50, "CALL INTERCEPTION COMBO: OutgoingCalls+Mic", "critical"),
            (["android.permission.READ_SMS",
              "android.permission.RECEIVE_SMS",
              "android.permission.INTERNET"],
             55, "SMS EXFIL COMBO: Read+Receive+Internet", "critical"),
            (["android.permission.BIND_DEVICE_ADMIN",
              "android.permission.INTERNET"],
             60, "DEVICE HIJACK COMBO: DeviceAdmin+Internet", "critical"),
        ]
        for combo_perms, pts, label, sev in combos:
            if all(p in perms for p in combo_perms):
                rs.add(pts, label, " + ".join(
                    p.replace("android.permission.", "") for p in combo_perms), sev,
                       tag="stalkerware")

        if "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms:
            rs.add(40, "Accessibility service binding",
                   "Can read screen content, simulate taps, extract passwords", "critical",
                   tag="stalkerware")

    # ── Manifest scoring ───────────────────────────────────────────────────
    def _score_manifest(self, manifest: dict, rs: RiskScore):
        if manifest.get("debuggable"):
            rs.add(25, "App is DEBUGGABLE",
                   "android:debuggable=true — allows ADB data extraction", "high")
        if manifest.get("allowBackup") == "true":
            rs.add(10, "ADB backup enabled",
                   "adb backup can extract all app data without root", "medium")
        if not manifest.get("networkSecurityConfig"):
            rs.add(5, "No network security config",
                   "May permit cleartext HTTP traffic", "low")

        # Obfuscated component names
        for comp_list, label in [
            (manifest.get("services", []),  "service"),
            (manifest.get("receivers", []), "receiver"),
        ]:
            for name in comp_list:
                short = name.split(".")[-1] if "." in name else name
                if len(short) <= 2 and short.isalpha():
                    rs.add(8, f"Obfuscated {label} name: {name[:50]}", "", "medium")
                    break

        # Exported components
        exp = manifest.get("exported_components", [])
        if len(exp) > 5:
            rs.add(10, f"{len(exp)} exported components",
                   "Exported activities/services may be exploitable", "medium")

        # Deep links
        dl = manifest.get("deep_links", [])
        if dl:
            rs.add(5, f"{len(dl)} deep link scheme(s) registered",
                   dl[0] if dl else "", "info")

    # ── SDK version vulnerabilities ────────────────────────────────────────
    def _score_sdk(self, min_sdk: str, target_sdk: str,
                   rs: RiskScore, result: dict):
        cves = []
        for sdk_str in (min_sdk, target_sdk):
            try:
                level = int(sdk_str)
                if level in SDK_VULNERABILITIES:
                    for cve in SDK_VULNERABILITIES[level]:
                        if cve not in cves:
                            cves.append(cve)
                            rs.add(8, f"SDK-level CVE: {cve}",
                                   f"SDK API {level}", "medium")
                if level < 21:
                    rs.add(15, f"Very old min SDK ({level})",
                           "Targets Android 5.0 or older — many CVEs", "high")
                elif level < 26:
                    rs.add(5, f"Low min SDK ({level})",
                           "Targets Android 8.0 or older", "low")
            except (ValueError, TypeError):
                pass
        result["sdk_cves"] = cves

    # ── Malware package check ──────────────────────────────────────────────
    def _check_malware_packages(self, pkg: str, rs: RiskScore, result: dict):
        hits = []
        for bad_pkg, (sev, desc) in MALWARE_PACKAGES.items():
            if pkg == bad_pkg or pkg.startswith(bad_pkg + "."):
                hits.append({"package": bad_pkg, "description": desc, "severity": sev})
                rs.add(90, f"KNOWN MALWARE: {desc}", pkg, "critical", tag="malware")
        result["malware_hits"] = hits

    # ── Intent filter checks ───────────────────────────────────────────────
    def _check_intent_filters(self, manifest: dict, rs: RiskScore, result: dict):
        filters  = manifest.get("intent_filters", [])
        dangerous = []
        for action in filters:
            if action in DANGEROUS_INTENTS:
                sev, desc = DANGEROUS_INTENTS[action]
                dangerous.append({"action": action, "desc": desc})
                pts = {"critical": 20, "high": 12, "medium": 5}.get(sev, 3)
                rs.add(pts, f"Intent: {action.split('.')[-1]}", desc, sev,
                       tag="intent")
        result["dangerous_intents"] = dangerous

    # ── Network security config ────────────────────────────────────────────
    def _check_network_config(self, app: AppFile, rs: RiskScore, result: dict):
        cfg_files = app.find(r'res/xml/network_security_config')
        info = {}
        for cfg_name in cfg_files[:1]:
            text = app.read_text(cfg_name)
            if not text:
                continue
            info["found"] = True
            if "cleartextTrafficPermitted=\"true\"" in text:
                rs.add(15, "Network config allows cleartext HTTP",
                       cfg_name, "high")
                info["cleartext_permitted"] = True
            if "<trust-anchors>" in text and "user" in text:
                rs.add(10, "Network config trusts user-installed CAs",
                       "Enables MITM with user cert", "medium")
                info["trusts_user_cas"] = True
            if "<pin-set>" in text:
                info["cert_pinning"] = True
                rs.add(-5, "Certificate pinning configured",
                       "Reduces MITM risk", "info")
        result["network_config"] = info

    # ── Native library checks ──────────────────────────────────────────────
    def _check_native_libs(self, libs: list, app: AppFile, rs: RiskScore) -> list:
        sus_libs = []
        for lib in libs:
            lib_name = Path(lib).stem.lower()
            for sig, (sev, desc) in SUSPICIOUS_LIBS.items():
                if sig in lib_name:
                    sus_libs.append({"lib": lib, "reason": desc, "severity": sev})
                    pts = {"critical": 50, "high": 30, "medium": 15}.get(sev, 10)
                    rs.add(pts, f"Suspicious library: {Path(lib).name}",
                           desc, sev, tag="native_lib")
                    break
        return sus_libs

    # ── Entropy analysis ───────────────────────────────────────────────────
    def _analyse_entropy(self, app: AppFile, dex_files: list) -> dict:
        info        = {"dex_entropies": [], "max_dex_entropy": 0.0,
                       "high_entropy_dex": False, "high_entropy_assets": []}
        for dex in dex_files[:4]:
            raw = app.read(dex, maxsize=512 * 1024)
            if raw:
                ent = _entropy(raw)
                info["dex_entropies"].append({"file": dex, "entropy": round(ent, 3)})
                if ent > info["max_dex_entropy"]:
                    info["max_dex_entropy"] = round(ent, 3)
        if info["max_dex_entropy"] > 7.2:
            info["high_entropy_dex"] = True

        for asset in app.find(r'^assets/'):
            raw = app.read(asset, maxsize=256 * 1024)
            if raw and len(raw) > 4096:
                ent = _entropy(raw)
                if ent > 7.5:
                    info["high_entropy_assets"].append(
                        {"file": asset, "entropy": round(ent, 3)})
        return info

    # ── String extraction ──────────────────────────────────────────────────
    def _extract_all_strings(self, app: AppFile) -> str:
        texts = []
        for dex_name in app.find(r'\.dex$')[:6]:
            raw = app.read(dex_name, maxsize=8 * 1024 * 1024)
            if raw:
                strings = re.findall(rb'[ -~]{6,}', raw)
                texts.append("\n".join(
                    s.decode("ascii", "ignore") for s in strings[:8000]))

        for asset in app.find(r'^assets/'):
            ext = Path(asset).suffix.lower()
            if ext in (".txt", ".js", ".json", ".xml", ".html",
                       ".cfg", ".ini", ".yaml", ".yml", ""):
                txt = app.read_text(asset)
                if txt: texts.append(txt[:80_000])

        for res in app.find(r'^res/.*\.xml$')[:30]:
            txt = app.read_text(res)
            if txt: texts.append(txt[:15_000])

        for meta in app.find(r'^META-INF/.*\.MF$')[:2]:
            txt = app.read_text(meta)
            if txt: texts.append(txt[:10_000])

        return "\n".join(texts)

    # ── String scanning ────────────────────────────────────────────────────
    @staticmethod
    def _scan_strings(text: str):
        secrets, str_hits, urls, ips = [], [], [], []
        seen_s = set()
        seen_h = set()

        for pattern, label, sev in SECRET_PATTERNS:
            try:
                for m in re.finditer(pattern, text):
                    val = m.group(0)
                    key = label + val[:20]
                    if key not in seen_s:
                        seen_s.add(key)
                        secrets.append({"label": label,
                                        "value": val[:80],
                                        "severity": sev})
            except re.error:
                pass

        for pattern, label, sev in SUSPICIOUS_STRINGS:
            try:
                m = re.search(pattern, text, re.I)
                if m and label not in seen_h:
                    seen_h.add(label)
                    str_hits.append({"label": label,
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

        return (secrets,
                str_hits,
                list(dict.fromkeys(urls)),
                list(dict.fromkeys(ips)))

    # ── String scoring ─────────────────────────────────────────────────────
    @staticmethod
    def _score_strings(secrets, str_hits, ips, urls, rs: RiskScore):
        for s in secrets:
            pts = {"critical": 40, "high": 25, "medium": 15}.get(s["severity"], 10)
            rs.add(pts, f"Secret: {s['label']}",
                   s["value"][:35], s["severity"], tag="secret")

        for h in str_hits:
            pts = {"critical": 35, "high": 20,
                   "medium": 10, "low": 5}.get(h["severity"], 5)
            rs.add(pts, h["label"], h["match"][:50], h["severity"])

        if ips:
            rs.add(15, f"{len(ips)} hardcoded IP address(es)",
                   ips[0], "medium")
        for url in urls:
            for pat in KNOWN_C2_PATTERNS:
                if re.search(pat, url, re.I):
                    rs.add(30, "Known C2/tunnel domain in URL", url[:60],
                           "critical", tag="c2")
                    break
        if any("onion" in u.lower() for u in urls):
            rs.add(40, "Tor .onion address embedded",
                   "Likely C2 infrastructure", "critical", tag="c2")

    # ── Ad SDK detection ───────────────────────────────────────────────────
    @staticmethod
    def _detect_ad_sdks(app: AppFile) -> list:
        found = []
        text  = "\n".join(app.namelist())
        for pkg, name in AD_TRACKING_SDKS.items():
            if pkg.replace(".", "/") in text:
                found.append(name)
        return found

    @staticmethod
    def _score_ad_sdks(ad_sdks: list, rs: RiskScore):
        n = len(ad_sdks)
        if n >= 5:
            rs.add(15, f"Aggressive tracking — {n} ad/analytics SDKs",
                   ", ".join(ad_sdks[:3]) + "…", "medium")
        elif n > 0:
            rs.add(5, f"{n} ad/analytics SDK(s)",
                   ", ".join(ad_sdks[:2]), "info")

    # ── Obfuscation detection ──────────────────────────────────────────────
    @staticmethod
    def _check_obfuscation(app: AppFile, dex_files: list) -> dict:
        result     = {"likely_obfuscated": False, "reason": "",
                      "indicators": [], "packer": None}
        indicators = []

        for n in app.namelist():
            nl = n.lower()
            if "proguard" in nl or "mapping.txt" in nl:
                indicators.append("ProGuard mapping file present")
            if nl.endswith("assets/classes.dex.dex"):
                indicators.append("Double-wrapped DEX (packer artifact)")

        # Short class names in DEX → ProGuard
        short_cls = 0
        for dex in dex_files[:3]:
            raw = app.read(dex, maxsize=4 * 1024 * 1024)
            if raw:
                short_cls += len(re.findall(rb'L[a-z]{1,2};', raw))
        if short_cls > 100:
            indicators.append(f"{short_cls} short class names — ProGuard minification")

        # Very sparse readable strings → packer / encryptor
        total_strings = 0
        for dex in dex_files[:2]:
            raw = app.read(dex, maxsize=4 * 1024 * 1024)
            if raw:
                total_strings += len(re.findall(rb'[ -~]{8,}', raw))
        if total_strings < 50 and dex_files:
            indicators.append("Extremely sparse readable strings — heavy obfuscation/packer")

        # Known packers
        for n in app.namelist():
            nl = n.lower()
            for packer in ("jiagu", "360packer", "bangcle", "ijiami", "liapp",
                           "nqshield", "dexprotect", "arxan", "allatori"):
                if packer in nl:
                    indicators.append(f"Known packer artifact: {packer}")
                    result["packer"] = packer

        if indicators:
            result["likely_obfuscated"] = True
            result["reason"]     = indicators[0]
            result["indicators"] = indicators
        return result

    # ── Certificate extraction ─────────────────────────────────────────────
    def _extract_certificate(self, app: AppFile) -> dict:
        cert = {"found": False, "subject": "", "issuer": "", "serial": "",
                "valid_from": "", "valid_to": "", "self_signed": False,
                "sha256": "", "debug_cert": False, "expired": False,
                "sig_algo": ""}

        for name in app.find(r'META-INF/.*\.(RSA|DSA|EC)$'):
            raw = app.read(name)
            if not raw:
                continue

            cert["found"]  = True
            cert["sha256"] = hashlib.sha256(raw).hexdigest()

            if crypto_mod:
                try:
                    from cryptography.hazmat.primitives.serialization.pkcs7 \
                        import load_der_pkcs7_certificates
                    from cryptography.x509.oid import NameOID
                    certs = load_der_pkcs7_certificates(raw)
                    if certs:
                        cx = certs[0]
                        def _name(n):
                            try:
                                return n.get_attributes_for_oid(
                                    NameOID.COMMON_NAME)[0].value
                            except Exception:
                                return str(n)

                        cert["subject"]   = _name(cx.subject)
                        cert["issuer"]    = _name(cx.issuer)
                        cert["serial"]    = str(cx.serial_number)
                        # Handle both old and new cryptography API
                        try:
                            vf = cx.not_valid_before_utc
                            vt = cx.not_valid_after_utc
                        except AttributeError:
                            vf = cx.not_valid_before
                            vt = cx.not_valid_after
                        cert["valid_from"]  = vf.isoformat()
                        cert["valid_to"]    = vt.isoformat()
                        cert["self_signed"] = cx.subject == cx.issuer
                        cert["expired"]     = vt < datetime.datetime.now(
                            datetime.timezone.utc)
                        try:
                            cert["sig_algo"] = cx.signature_hash_algorithm.name
                        except Exception:
                            pass
                        subj_low = cert["subject"].lower()
                        if "android debug" in subj_low or subj_low == "unknown":
                            cert["debug_cert"] = True
                except Exception as e:
                    _log.debug("cert parse: %s", e)
            break
        return cert

    def _score_certificate(self, cert: dict, rs: RiskScore):
        if not cert.get("found"):
            rs.add(20, "No signing certificate found", "", "high")
            return
        if cert.get("debug_cert"):
            rs.add(30, "Signed with Android DEBUG certificate",
                   "Dev/test build — should not be distributed", "high")
        if cert.get("self_signed"):
            rs.add(10, "Self-signed certificate", "", "medium")
        if cert.get("expired"):
            rs.add(15, "Certificate has EXPIRED",
                   cert.get("valid_to", ""), "high")
        algo = cert.get("sig_algo", "").lower()
        if algo in ("md5", "sha1"):
            rs.add(10, f"Weak certificate signature algorithm: {algo.upper()}",
                   "SHA-256 or stronger recommended", "medium")
