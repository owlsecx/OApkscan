"""What is looked for in an app."""

from __future__ import annotations

from typing import Dict, FrozenSet, List, Tuple

DANGEROUS_PERMISSIONS: Dict[str, Tuple[str, str]] = {
    # SMS / Telephony — critical
    "android.permission.READ_SMS":                    ("critical", "Read all SMS messages"),
    "android.permission.RECEIVE_SMS":                 ("critical", "Intercept incoming SMS/OTP"),
    "android.permission.SEND_SMS":                    ("high",     "Send SMS"),
    "android.permission.RECEIVE_MMS":                 ("high",     "Intercept MMS messages"),
    "android.permission.READ_CALL_LOG":               ("critical", "Read all call history"),
    "android.permission.WRITE_CALL_LOG":              ("high",     "Modify call log"),
    "android.permission.PROCESS_OUTGOING_CALLS":      ("critical", "Intercept outgoing calls"),
    "android.permission.CALL_PHONE":                  ("high",     "Make phone calls"),
    "android.permission.BROADCAST_SMS":               ("critical", "Broadcast SMS to all apps"),
    # Audio / Camera
    "android.permission.RECORD_AUDIO":                ("critical", "Microphone access"),
    "android.permission.CAMERA":                      ("high",     "Camera access"),
    "android.permission.CAPTURE_AUDIO_OUTPUT":        ("critical", "Capture system audio output"),
    # Location
    "android.permission.ACCESS_FINE_LOCATION":        ("high",     "Precise GPS location"),
    "android.permission.ACCESS_COARSE_LOCATION":      ("medium",   "Approximate location"),
    "android.permission.ACCESS_BACKGROUND_LOCATION":  ("critical", "Background location — always on"),
    # Contacts / Accounts
    "android.permission.READ_CONTACTS":               ("high",     "Read all contacts"),
    "android.permission.WRITE_CONTACTS":              ("medium",   "Write/modify contacts"),
    "android.permission.GET_ACCOUNTS":                ("high",     "Enumerate device accounts"),
    "android.permission.AUTHENTICATE_ACCOUNTS":       ("high",     "Authenticate as account"),
    "android.permission.USE_CREDENTIALS":             ("high",     "Use account credentials"),
    # Device administration
    "android.permission.BIND_DEVICE_ADMIN":           ("critical", "Full device admin control"),
    "android.permission.INSTALL_PACKAGES":            ("critical", "Silent APK installation"),
    "android.permission.REQUEST_INSTALL_PACKAGES":    ("high",     "Request to install APKs"),
    "android.permission.DELETE_PACKAGES":             ("high",     "Delete installed apps"),
    "android.permission.CHANGE_COMPONENT_ENABLED_STATE": ("low", "Enable/disable app components"),
    # Accessibility / Overlay
    "android.permission.BIND_ACCESSIBILITY_SERVICE":  ("critical", "Accessibility service: sees the screen and can press buttons"),
    "android.permission.SYSTEM_ALERT_WINDOW":         ("high",     "Draw overlay over other apps"),
    "android.permission.CAPTURE_SECURE_VIDEO_OUTPUT": ("critical", "Capture secure video output"),
    # Storage
    "android.permission.READ_EXTERNAL_STORAGE":       ("medium",   "Read all external files"),
    "android.permission.WRITE_EXTERNAL_STORAGE":      ("medium",   "Write all external files"),
    "android.permission.MANAGE_EXTERNAL_STORAGE":     ("high",     "Manage all storage (All Files Access)"),
    # Network / Boot
    "android.permission.RECEIVE_BOOT_COMPLETED":      ("low", "Start with the device"),
    "android.permission.CHANGE_NETWORK_STATE":        ("low", "Change network settings"),
    "android.permission.CHANGE_WIFI_STATE":           ("low", "Control WiFi on/off"),
    "android.permission.INTERNET":                    ("low", "Internet access"),
    # Device state
    "android.permission.READ_PHONE_STATE":            ("medium",   "Read IMEI / phone state"),
    "android.permission.READ_PHONE_NUMBERS":          ("medium",   "Read phone number"),
    "android.permission.USE_BIOMETRIC":               ("low", "Access biometric sensors"),
    "android.permission.DISABLE_KEYGUARD":            ("high",     "Disable lock screen"),
    "android.permission.WAKE_LOCK":                   ("low", "Keep the device awake"),
    "android.permission.FOREGROUND_SERVICE":          ("low", "Run foreground service"),
    "android.permission.READ_SYNC_SETTINGS":          ("low", "Read sync configuration"),
    # Other sensitive
    "android.permission.NFC":                         ("low", "NFC access"),
    "android.permission.BLUETOOTH_CONNECT":           ("low", "Bluetooth connections"),
    "android.permission.UWB_RANGING":                 ("low", "UWB precise ranging"),
    "android.permission.HIDE_OVERLAY_WINDOWS":        ("low", "Keep overlays of others away"),
    "android.permission.MANAGE_MEDIA":                ("low", "Manage media files"),
    "android.permission.READ_MEDIA_IMAGES":           ("medium",   "Read media images"),
    "android.permission.READ_MEDIA_VIDEO":            ("medium",   "Read media video"),
    "android.permission.READ_MEDIA_AUDIO":            ("medium",   "Read media audio"),
    "android.permission.SCHEDULE_EXACT_ALARM":        ("low", "Schedule exact alarms"),
    "android.permission.USE_EXACT_ALARM":             ("low", "Use exact alarm"),
    "android.permission.PACKAGE_USAGE_STATS":         ("high",     "Read app usage statistics"),
    "android.permission.QUERY_ALL_PACKAGES":          ("medium",   "List all installed apps"),
    "android.permission.GET_TASKS":                   ("low", "Get running tasks list"),
}

# more says a combination: (rule, one of each group, points, label, severity)
COMBINATIONS: List[Tuple[str, Tuple[Tuple[str, ...], ...], int, str, str]] = [
    ("surveillance", (("RECORD_AUDIO",), ("ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"), ("READ_SMS", "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS"), ("INTERNET",)),
     30, "Can follow a person: microphone, place and messages or calls", "critical"),
    ("device-control", (("BIND_ACCESSIBILITY_SERVICE",), ("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "RECEIVE_SMS"), ("INTERNET",)),
     30, "Can operate the device by itself, as banking trojans do", "critical"),
    ("sms-theft", (("RECEIVE_SMS", "READ_SMS"), ("RECEIVE_BOOT_COMPLETED",), ("INTERNET",)),
     15, "Can pass on text messages from the start of the device", "high"),
    ("call-interception", (("PROCESS_OUTGOING_CALLS", "READ_CALL_LOG"), ("RECORD_AUDIO",), ("INTERNET",)),
     10, "Can record calls and pass them on", "high"),
    ("device-admin", (("BIND_DEVICE_ADMIN",), ("INTERNET",)), 12, "Can become administrator of the device", "high"),
    ("installer", (("REQUEST_INSTALL_PACKAGES", "INSTALL_PACKAGES"), ("SYSTEM_ALERT_WINDOW",), ("INTERNET",)),
     10, "Can install other apps and cover the screen", "high"),
]

# Known by name only: such software can use any other name as well
MALWARE_PACKAGES: Dict[str, str] = {
    "com.mspy": "mSpy — commercial stalkerware",
    "com.flexispy": "FlexiSPY — advanced stalkerware",
    "net.iKeyMonitor": "iKeyMonitor — keylogger",
    "com.hoverwatch": "Hoverwatch — stalkerware",
    "com.spyic": "Spyic — stalkerware",
    "com.cocospy": "Cocospy — stalkerware",
    "com.xnspy": "XNSPY — stalkerware",
    "com.umobix": "uMobix — stalkerware",
    "com.eyezy": "EyeZy — stalkerware",
    "com.moniterro": "Moniterro — stalkerware",
    "com.spyzie": "Spyzie — stalkerware",
    "com.spyine": "Spyine — stalkerware",
    "com.clevguard": "Clevguard — stalkerware",
    "com.fonemonitor": "FoneMonitor — stalkerware",
    "com.thetruthspy": "TheTruthSpy — stalkerware",
    "com.highster": "Highster Mobile — stalkerware",
    "com.copy9": "Copy9 — stalkerware",
    "com.spybubble": "SpyBubble — stalkerware",
    "com.saferspy": "SaferSpy — stalkerware",
    "com.talklog": "TalkLog — call recorder / stalkerware",
    "com.androrat": "AndroRAT — Remote Access Trojan",
    "org.spynote": "SpyNote — Android RAT",
    "com.droidjack": "DroidJack — RAT",
    "com.ahmyth": "AhMyth RAT",
    "com.dendroid": "Dendroid — RAT toolkit",
    "com.sova.android": "SOVA Banking Trojan",
    "com.flubot": "FluBot Banking Trojan",
    "com.sharkbot": "SharkBot Banking Trojan",
    "com.anatsa": "Anatsa Banking Trojan",
    "com.teabot": "TeaBot Banking Trojan",
    "com.aberebot": "AbereBot Banking Trojan",
    "com.eventbot": "EventBot Banking Trojan",
    "com.cerberus": "Cerberus Banking Trojan",
    "com.gustuff": "Gustuff Banking Trojan",
    "com.hydra.rat": "Hydra Banking Trojan",
    "com.banker.alien": "AlienBot Banking Trojan",
    "com.ginp": "GinP Banking Trojan",
    "com.coper": "Coper Banking Trojan",
    "com.hook.android": "Hook Banking RAT",
    "com.ermac.android": "ERMAC Banking Trojan",
    "com.revcode": "Revcode WebMonitor RAT",
    "com.agent.bt": "Ztorg adware Trojan",
    "com.mobisummer": "Mobisummer adware",
    "com.metasploit.stage": "Metasploit Android payload",
    "net.droidjack.server": "DroidJack — RAT",
    "ahmyth.mine.king.ahmyth": "AhMyth RAT",
}

# the same inside other apps, where they were put in
MALWARE_CLASSES: Dict[str, str] = {
    "com.metasploit.stage": "Metasploit Android payload",
    "com.metasploit.meterpreter": "Meterpreter",
    "net.droidjack.server": "DroidJack — RAT",
    "ahmyth.mine.king.ahmyth": "AhMyth RAT",
}

# what the code refers to: (rule, classes, methods, points, label, severity); no class means any
CODE_RULES: List[Tuple[str, FrozenSet[str], FrozenSet[str], int, str, str]] = [
    (rule, frozenset(classes), frozenset(methods), points, label, sev) for rule, classes, methods, points, label, sev in (
        ("code-dex-loading", ("dalvik.system.DexClassLoader", "dalvik.system.InMemoryDexClassLoader"), ("<init>",), 4, "Loads further code while running", "high"),
        ("code-exec", ("java.lang.Runtime", "java.lang.ProcessBuilder"), ("exec", "start"), 2, "Starts other programs", "medium"),
        ("code-sms-send", ("android.telephony.SmsManager",), ("sendTextMessage", "sendMultipartTextMessage", "sendDataMessage"), 3, "Sends text messages", "high"),
        ("code-sms-hide", (), ("abortBroadcast",), 4, "Can keep incoming messages from other apps", "high"),
        ("code-control", (), ("performGlobalAction", "dispatchGesture"), 4, "Presses buttons through accessibility", "high"),
        ("code-admin", ("android.app.admin.DevicePolicyManager",), ("lockNow", "wipeData", "resetPassword"), 5, "Locks or wipes the device", "high"),
        ("code-screen", ("android.media.projection.MediaProjectionManager",), ("createScreenCaptureIntent", "getMediaProjection"), 3, "Records the screen", "medium"),
        ("code-audio", ("android.media.AudioRecord", "android.media.MediaRecorder"), ("startRecording", "setAudioSource"), 2, "Records sound", "medium"),
        ("code-camera", ("android.hardware.Camera", "android.hardware.camera2.CameraManager"), ("open", "takePicture", "openCamera"), 1, "Uses the camera", "low"),
        ("code-location", ("android.location.LocationManager",), ("getLastKnownLocation", "requestLocationUpdates"), 1, "Reads the place", "low"),
        ("code-device-id", ("android.telephony.TelephonyManager",), ("getDeviceId", "getImei", "getSubscriberId", "getLine1Number", "getSimSerialNumber"), 2, "Reads numbers of device or SIM", "medium"),
        ("code-app-list", ("android.content.pm.PackageManager",), ("getInstalledPackages", "getInstalledApplications"), 1, "Lists the installed apps", "low"),
        ("code-clipboard", ("android.content.ClipboardManager",), ("getPrimaryClip",), 1, "Reads the clipboard", "low"),
        ("code-debugger", ("android.os.Debug",), ("isDebuggerConnected",), 1, "Notices a debugger", "low"),
    )
]

ROOT_PATHS = ("/system/xbin/su", "/system/bin/su", "/sbin/su", "/system/app/Superuser.apk", "com.topjohnwu.magisk", "/data/adb/magisk")

# (pattern, label, severity); the text around a key must not belong to it
SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    (r"(?<![\w-])AIza[0-9A-Za-z_-]{35}(?![\w-])", "Google API key (usual in apps, must be restricted)", "medium"),
    (r"(?<![\w-])AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{134}(?![\w-])", "Firebase server key", "critical"),
    (r"(?<![\w-])ya29\.[0-9A-Za-z_-]{20,}", "Google OAuth2 token", "critical"),
    (r"(?<!\w)(?:AKIA|ASIA)[0-9A-Z]{16}(?!\w)", "AWS access key ID", "critical"),
    (r"(?i)aws[_-]?secret[\w-]{0,20}['\"]?\s*[=:]\s*['\"]?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])", "AWS secret key", "critical"),
    (r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{80,}", "Azure storage connection", "critical"),
    (r"(?<!\w)[sr]k_live_[0-9a-zA-Z]{24,}", "Stripe secret key", "critical"),
    (r"(?<!\w)[sr]k_test_[0-9a-zA-Z]{24,}", "Stripe test key", "medium"),
    (r"(?<!\w)gh[pousr]_[0-9a-zA-Z]{36}(?!\w)", "GitHub token", "critical"),
    (r"(?<!\w)github_pat_[A-Za-z0-9_]{60,}", "GitHub fine-grained token", "critical"),
    (r"(?<!\w)xox[baprs]-[0-9A-Za-z-]{20,}", "Slack token", "critical"),
    (r"https://hooks\.slack\.com/services/T\w+/B\w+/\w+", "Slack webhook", "high"),
    (r"https://(?:discord|discordapp)\.com/api/webhooks/\d+/[\w-]+", "Discord webhook", "high"),
    (r"(?<!\w)\d{8,10}:AA[A-Za-z0-9_-]{33}(?![\w-])", "Telegram bot token", "critical"),
    (r"(?<!\w)EAA[A-Za-z0-9]{80,}(?!\w)", "Facebook access token", "critical"),
    (r"(?<!\w)SK[0-9a-f]{32}(?!\w)", "Twilio API key", "high"),
    (r"(?<!\w)SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![\w-])", "SendGrid API key", "critical"),
    (r"(?<![\w-])key-[0-9a-f]{32}(?!\w)", "Mailgun API key", "critical"),
    (r"(?<!\w)pat-[a-z]{2}\d?-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", "HubSpot private app token", "critical"),
    (r"(?i)(?<![a-z])(?:password|passwd|secret|api[_-]?key|token)['\"]?\s*[=:]\s*['\"][^'\"\s{}<>$%]{8,}['\"]", "Password or key written in the app", "high"),
    (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----\s*[A-Za-z0-9+/]", "Private key", "critical"),
    (r"-----BEGIN PGP PRIVATE KEY BLOCK-----", "PGP private key", "critical"),
    (r"(?<![\w-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "JSON web token", "high"),
    (r"(?i)(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|ftp)://[^\s:/@]+:[^\s:/@]+@[\w.-]+", "Login of a server in an address", "critical"),
]

# names behind which a private computer can stand
DYNAMIC_HOSTS = (".duckdns.org", ".no-ip.biz", ".no-ip.org", ".no-ip.com", ".no-ip.info", ".ddns.net", ".hopto.org", ".zapto.org", ".sytes.net",
                 ".ngrok.io", ".ngrok-free.app", ".ngrok.app", ".serveo.net", ".pagekite.me", ".trycloudflare.com", ".loca.lt", ".portmap.io")

# written in every app, never visited
NAMESPACE_HOSTS = {"schemas.android.com", "www.w3.org", "ns.adobe.com", "xmlpull.org", "java.sun.com", "xml.org", "www.apple.com", "purl.org", "schemas.xmlsoap.org"}

AD_TRACKING_SDKS: Dict[str, str] = {
    "com.facebook.ads":             "Facebook Audience Network",
    "com.google.android.gms.ads":  "Google AdMob",
    "com.unity3d.ads":             "Unity Ads",
    "com.ironsource.mediationsdk": "IronSource",
    "com.applovin":                "AppLovin",
    "com.chartboost":              "Chartboost",
    "com.vungle":                  "Vungle/Liftoff",
    "io.branch.referral":          "Branch.io",
    "com.amplitude":               "Amplitude Analytics",
    "com.segment.analytics":       "Segment",
    "com.mixpanel.android":        "Mixpanel",
    "com.appsflyer":               "AppsFlyer",
    "com.adjust.sdk":              "Adjust",
    "com.flurry":                  "Flurry Analytics",
    "com.braze":                   "Braze",
    "com.onesignal":               "OneSignal",
    "com.crashlytics":             "Crashlytics",
    "io.sentry":                   "Sentry",
    "com.moengage":                "MoEngage",
    "com.clevertap":               "CleverTap",
    "com.singular.sdk":            "Singular",
    "com.tenjin":                  "Tenjin",
    "io.kochava":                  "Kochava",
    "com.bytedance.sdk":           "TikTok / ByteDance SDK",
    "com.inmobi.ads":              "InMobi Ads",
    "com.revmob":                  "RevMob",
    "com.startapp":                "StartApp",
    "net.pubnative":               "PubNative",
}

SUSPICIOUS_LIBS: Dict[str, Tuple[str, str]] = {
    "libhook":      ("high",     "Generic hooking library"),
    "libinject":    ("critical", "Code injection library"),
    "libdump":      ("high",     "Memory dump library"),
    "libfrida":     ("critical", "Frida instrumentation gadget"),
    "libsubstrate": ("high",     "Cydia Substrate hooking"),
    "libhide":      ("high",     "Process / file hiding"),
    "libroot":      ("critical", "Root access library"),
    "libsu":        ("critical", "Su / root bridge"),
    "libxposed":    ("critical", "Xposed framework hooking"),
    "libriru":      ("critical", "Riru root injection framework"),
    "liblsposed":   ("critical", "LSPosed framework"),
    "libmagisk":    ("critical", "Magisk root module"),
    "libshadowhook":("high",     "ShadowHook inline hook"),
    "libdobby":     ("high",     "Dobby inline hook"),
    "libwhale":     ("high",     "Whale hook library"),
    "libzygisk":    ("critical", "Zygisk module — root injection"),
    "libkitty":     ("high",     "KittyMemory patch library"),
    "libmsf":       ("critical", "Metasploit native library"),
    "libpayload":   ("high",     "Generic payload library"),
    "libdexmod":    ("critical", "DEX modification library"),
}

PACKER_LIBS: Dict[str, str] = {
    "libjiagu": "360 Jiagu", "libjiagu_art": "360 Jiagu", "libprotectclass": "360", "libsecexe": "Bangcle", "libsecmain": "Bangcle", "libsecshell": "Bangcle",
    "libexec": "Ijiami", "libexecmain": "Ijiami", "ijiami.dat": "Ijiami", "ijiami.ajm": "Ijiami", "libnqshield": "NQ Shield", "libdexhelper": "SecNeo",
    "libchaosvmp": "Nagain", "libbaiduprotect": "Baidu", "libtup": "Tencent Legu", "libshell": "Tencent Legu", "libshella": "Tencent Legu", "libshellx": "Tencent Legu", "libtosprotection": "Tencent",
    "libdexprotector": "DexProtector", "libapkprotect": "APKProtect", "liappclient": "LIAPP", "libmobisec": "Alibaba", "libsgmain": "Alibaba",
}

DANGEROUS_INTENTS: Dict[str, Tuple[str, str]] = {
    "android.provider.Telephony.SMS_RECEIVED": ("high", "Sees every incoming message"),
    "android.provider.Telephony.SMS_DELIVER": ("medium", "Wants to be the app for messages"),
    "android.intent.action.NEW_OUTGOING_CALL": ("high", "Sees every outgoing call"),
    "android.app.action.DEVICE_ADMIN_ENABLED": ("medium", "Can become administrator of the device"),
    "android.intent.action.BOOT_COMPLETED": ("low", "Starts with the device"),
    "android.intent.action.QUICKBOOT_POWERON": ("low", "Starts with the device"),
}

# ── iOS ──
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

IOS_COMBINATION = ({"NSMicrophoneUsageDescription"}, {"NSLocationAlwaysUsageDescription", "NSLocationAlwaysAndWhenInUseUsageDescription"}, {"NSContactsUsageDescription"})

RISKY_ENTITLEMENTS: Dict[str, Tuple[str, str]] = {
    "com.apple.security.device.microphone":                ("medium", "Hardened runtime mic"),
    "com.apple.security.device.camera":                    ("medium",   "Hardened runtime cam"),
    "com.apple.developer.icloud-services":                 ("medium",   "iCloud access"),
    "com.apple.developer.healthkit":                       ("medium",   "HealthKit access"),
    "keychain-access-groups":                              ("low",      "Keychain sharing"),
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

IOS_LIBS: Dict[str, Tuple[str, str]] = {
    "fridagadget": ("critical", "Frida instrumentation gadget"), "frida": ("critical", "Frida instrumentation gadget"),
    "cydiasubstrate": ("high", "Cydia Substrate hooking"), "libsubstrate": ("high", "Cydia Substrate hooking"), "libsubstitute": ("high", "Substitute hooking"),
    "libhooker": ("high", "libhooker"), "libcycript": ("high", "Cycript console"), "ellekit": ("high", "ElleKit hooking"), "revealserver": ("medium", "Reveal debugging"),
}

JAILBREAK_PATHS = ("/Applications/Cydia.app", "/Library/MobileSubstrate", "/private/var/lib/apt", "cydia://package", "/var/jb")
