#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║          OAPKSCAN  —  APK / IPA Static Analysis Engine  v2.0            ║
# ║   Permissions · Secrets · Malware · Obfuscation · Certs · Entropy       ║
# ║   Intents · Deep Links · Network Config · C2 · Stalkerware · Trojans    ║
# ╠══════════════════════════════════════════════════════════════════════════╣
# ║  Author   : khaled.s.haddad                                              ║
# ║  Website  : owlsec.org                                                   ║
# ║  Version  : 2.0  (Professional Edition)                                  ║
# ║  Platform : Linux / macOS / Windows  ·  Python 3.8+                     ║
# ╚══════════════════════════════════════════════════════════════════════════╝

import os, sys, re, json, zipfile, hashlib, math, struct, threading, time
import datetime, argparse, logging, csv, html, traceback, shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from collections import defaultdict, Counter
from typing import Optional, List, Dict, Tuple, Any
from concurrent.futures import ThreadPoolExecutor, as_completed



# ── Version & metadata ─────────────────────────────────────────────────────
__version__   = "2.1"


__author__    = "khaled.s.haddad"


__website__   = "owlsec.org"


__tool__      = "OAPKSCAN"



# ── Global logger ──────────────────────────────────────────────────────────
_log = logging.getLogger("oapkscan")




# ═══════════════════════════════════════════════════════════════════════════
#   BANNER & HELP
# ═══════════════════════════════════════════════════════════════════════════

BANNER_ART = r"""
   ██████╗  █████╗ ██████╗ ██╗  ██╗███████╗ ██████╗ █████╗ ███╗
  ██╔═══██╗██╔══██╗██╔══██╗██║ ██╔╝██╔════╝██╔════╝██╔══██╗████╗
  ██║   ██║███████║██████╔╝█████╔╝ ███████╗██║     ███████║██╔██╗
  ██║   ██║██╔══██║██╔═══╝ ██╔═██╗ ╚════██║██║     ██╔══██║██║╚█╗
  ╚██████╔╝██║  ██║██║     ██║  ██╗███████║╚██████╗██║  ██║██║ ╚╝
   ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝
"""




# ═══════════════════════════════════════════════════════════════════════════
#   SIGNATURE DATABASES
# ═══════════════════════════════════════════════════════════════════════════

# ── Dangerous Android permissions ──────────────────────────────────────────
DANGEROUS_PERMISSIONS: Dict[str, Tuple[str, str]] = {
    # SMS / Telephony — critical
    "android.permission.READ_SMS":                    ("critical", "Read all SMS messages"),
    "android.permission.RECEIVE_SMS":                 ("critical", "Intercept incoming SMS/OTP"),
    "android.permission.SEND_SMS":                    ("high",     "Send SMS without user consent"),
    "android.permission.RECEIVE_MMS":                 ("high",     "Intercept MMS messages"),
    "android.permission.READ_CALL_LOG":               ("critical", "Read all call history"),
    "android.permission.WRITE_CALL_LOG":              ("high",     "Modify call log"),
    "android.permission.PROCESS_OUTGOING_CALLS":      ("critical", "Intercept outgoing calls"),
    "android.permission.CALL_PHONE":                  ("high",     "Make phone calls silently"),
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
    "android.permission.CHANGE_COMPONENT_ENABLED_STATE": ("high",  "Enable/disable app components"),
    # Accessibility / Overlay
    "android.permission.BIND_ACCESSIBILITY_SERVICE":  ("critical", "Accessibility — keylogger risk"),
    "android.permission.SYSTEM_ALERT_WINDOW":         ("high",     "Draw overlay over other apps"),
    "android.permission.CAPTURE_SECURE_VIDEO_OUTPUT": ("critical", "Capture secure video output"),
    # Storage
    "android.permission.READ_EXTERNAL_STORAGE":       ("medium",   "Read all external files"),
    "android.permission.WRITE_EXTERNAL_STORAGE":      ("medium",   "Write all external files"),
    "android.permission.MANAGE_EXTERNAL_STORAGE":     ("high",     "Manage all storage (All Files Access)"),
    # Network / Boot
    "android.permission.RECEIVE_BOOT_COMPLETED":      ("high",     "Auto-start on device boot"),
    "android.permission.CHANGE_NETWORK_STATE":        ("medium",   "Change network settings"),
    "android.permission.CHANGE_WIFI_STATE":           ("medium",   "Control WiFi on/off"),
    "android.permission.INTERNET":                    ("low",      "Internet access"),
    # Device state
    "android.permission.READ_PHONE_STATE":            ("medium",   "Read IMEI / phone state"),
    "android.permission.READ_PHONE_NUMBERS":          ("medium",   "Read phone number"),
    "android.permission.USE_BIOMETRIC":               ("medium",   "Access biometric sensors"),
    "android.permission.DISABLE_KEYGUARD":            ("high",     "Disable lock screen"),
    "android.permission.WAKE_LOCK":                   ("medium",   "Prevent CPU sleep"),
    "android.permission.FOREGROUND_SERVICE":          ("medium",   "Run foreground service"),
    "android.permission.READ_SYNC_SETTINGS":          ("medium",   "Read sync configuration"),
    # Other sensitive
    "android.permission.NFC":                         ("medium",   "NFC access"),
    "android.permission.BLUETOOTH_CONNECT":           ("medium",   "Bluetooth connections"),
    "android.permission.UWB_RANGING":                 ("medium",   "UWB precise ranging"),
    "android.permission.HIDE_OVERLAY_WINDOWS":        ("high",     "Hide overlay windows"),
    "android.permission.MANAGE_MEDIA":                ("medium",   "Manage media files"),
    "android.permission.READ_MEDIA_IMAGES":           ("medium",   "Read media images"),
    "android.permission.READ_MEDIA_VIDEO":            ("medium",   "Read media video"),
    "android.permission.READ_MEDIA_AUDIO":            ("medium",   "Read media audio"),
    "android.permission.SCHEDULE_EXACT_ALARM":        ("medium",   "Schedule exact alarms"),
    "android.permission.USE_EXACT_ALARM":             ("medium",   "Use exact alarm"),
    "android.permission.PACKAGE_USAGE_STATS":         ("high",     "Read app usage statistics"),
    "android.permission.QUERY_ALL_PACKAGES":          ("medium",   "List all installed apps"),
    "android.permission.GET_TASKS":                   ("high",     "Get running tasks list"),
}



# ── Secret & key patterns ──────────────────────────────────────────────────
SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    # Google / Firebase
    (r'AIza[0-9A-Za-z\-_]{35}',                        "Google API Key",              "critical"),
    (r'AAAA[A-Za-z0-9_\-]{134}',                       "Firebase Server Key",         "critical"),
    (r'ya29\.[0-9A-Za-z\-_]+',                         "Google OAuth2 Token",         "critical"),
    (r'1:[0-9]{12}:android:[0-9a-f]{32}',              "Firebase Android App ID",     "high"),
    # AWS
    (r'AKIA[0-9A-Z]{16}',                              "AWS Access Key ID",           "critical"),
    (r'ASIA[0-9A-Z]{16}',                              "AWS Temporary Access Key",    "critical"),
    (r'[Aa][Ww][Ss][_\-]?[Ss]ecret.{0,20}[A-Za-z0-9/+=]{40}', "AWS Secret Key",     "critical"),
    (r's3\.amazonaws\.com/[a-z0-9\-\.]{3,63}',         "AWS S3 Bucket URL",           "medium"),
    (r'[Aa][Ww][Ss][_\-]?[Ss]ession[_\-]?[Tt]oken.{0,10}[A-Za-z0-9/+=]{100,}',
                                                       "AWS Session Token",           "critical"),
    # Azure
    (r'DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}',
                                                       "Azure Storage Connection",    "critical"),
    (r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}.*[Ss]ecret',
                                                       "Azure Client Secret",         "high"),
    # Stripe
    (r'sk_(live|test)_[0-9a-zA-Z]{24,}',              "Stripe Secret Key",           "critical"),
    (r'pk_(live|test)_[0-9a-zA-Z]{24,}',              "Stripe Publishable Key",      "medium"),
    (r'rk_(live|test)_[0-9a-zA-Z]{24,}',              "Stripe Restricted Key",       "critical"),
    # GitHub
    (r'ghp_[0-9a-zA-Z]{36}',                          "GitHub Personal Token",       "critical"),
    (r'ghs_[0-9a-zA-Z]{36}',                          "GitHub Server Token",         "critical"),
    (r'gho_[0-9a-zA-Z]{36}',                          "GitHub OAuth Token",          "critical"),
    (r'github_pat_[A-Za-z0-9_]{22,}',                 "GitHub Fine-Grained Token",   "critical"),
    # Slack
    (r'xox[baprs]-[0-9A-Za-z\-]+',                    "Slack Token",                 "critical"),
    (r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+',
                                                       "Slack Webhook URL",           "high"),
    # Facebook / Meta
    (r'EAACEdEose0cBA[0-9A-Za-z]+',                   "Facebook Access Token",       "critical"),
    # Twilio
    (r'AC[0-9a-f]{32}',                               "Twilio Account SID",          "high"),
    (r'SK[0-9a-f]{32}',                               "Twilio API Key",              "critical"),
    # SendGrid
    (r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}',  "SendGrid API Key",            "critical"),
    # Mailgun
    (r'key-[0-9a-zA-Z]{32}',                          "Mailgun API Key",             "critical"),
    # HubSpot
    (r'pat-[a-z]{2}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
                                                       "HubSpot Private App Token",  "critical"),
    # Generic hardcoded credentials
    (r'[Pp]assword\s*[=:]\s*["\'][^"\']{6,}["\']',    "Hardcoded Password",          "high"),
    (r'[Ss]ecret\s*[=:]\s*["\'][^"\']{8,}["\']',      "Hardcoded Secret",            "high"),
    (r'[Tt]oken\s*[=:]\s*["\'][^"\']{8,}["\']',       "Hardcoded Token",             "high"),
    (r'[Aa][Pp][Ii][_\-]?[Kk]ey\s*[=:]\s*["\'][^"\']{8,}["\']', "Hardcoded API Key","high"),
    (r'[Pp]rivate[_\-]?[Kk]ey\s*[=:]\s*["\'][^"\']{16,}["\']',  "Hardcoded Private Key","critical"),
    # PKI
    (r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',   "Embedded Private Key",        "critical"),
    (r'-----BEGIN CERTIFICATE-----',                   "Embedded Certificate",        "medium"),
    (r'-----BEGIN PGP PRIVATE KEY BLOCK-----',         "Embedded PGP Private Key",   "critical"),
    # Network
    (r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[:/]',  "Hardcoded IP URL",       "high"),
    (r'"(\d{1,3}\.){3}\d{1,3}"',                      "Hardcoded IP Address",        "medium"),
    (r'storage\.googleapis\.com/[a-z0-9\-]+',         "GCS Bucket URL",              "medium"),
    # JWT
    (r'eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_.+/=]*',
                                                       "JSON Web Token (JWT)",        "high"),
    # Cryptocurrency
    (r'[13][a-km-zA-HJ-NP-Z1-9]{25,34}',              "Bitcoin Address",             "info"),
    (r'0x[0-9a-fA-F]{40}',                            "Ethereum Address",            "info"),
]



# ── Known malware / stalkerware packages ───────────────────────────────────
MALWARE_PACKAGES: Dict[str, Tuple[str, str]] = {
    # Stalkerware
    "com.mspy":              ("critical", "mSpy — commercial stalkerware"),
    "com.flexispy":          ("critical", "FlexiSPY — advanced stalkerware"),
    "net.iKeyMonitor":       ("critical", "iKeyMonitor — keylogger"),
    "com.hoverwatch":        ("critical", "Hoverwatch — stalkerware"),
    "com.spyic":             ("critical", "Spyic — stalkerware"),
    "com.cocospy":           ("critical", "Cocospy — stalkerware"),
    "com.xnspy":             ("critical", "XNSPY — stalkerware"),
    "com.umobix":            ("critical", "uMobix — stalkerware"),
    "com.eyezy":             ("critical", "EyeZy — stalkerware"),
    "com.moniterro":         ("critical", "Moniterro — stalkerware"),
    "com.spyzie":            ("critical", "Spyzie — stalkerware"),
    "com.spyine":            ("critical", "Spyine — stalkerware"),
    "com.clevguard":         ("critical", "Clevguard — stalkerware"),
    "com.fonemonitor":       ("critical", "FoneMonitor — stalkerware"),
    "com.thetruthspy":       ("critical", "TheTruthSpy — stalkerware"),
    "com.highster":          ("critical", "Highster Mobile — stalkerware"),
    "com.copy9":             ("critical", "Copy9 — stalkerware"),
    "com.spybubble":         ("critical", "SpyBubble — stalkerware"),
    "com.saferspy":          ("critical", "SaferSpy — stalkerware"),
    "com.talklog":           ("critical", "TalkLog — call recorder / stalkerware"),
    # RATs
    "com.androrat":          ("critical", "AndroRAT — Remote Access Trojan"),
    "org.spynote":           ("critical", "SpyNote — Android RAT"),
    "com.droidjack":         ("critical", "DroidJack — RAT"),
    "com.ahmyth":            ("critical", "AhMyth RAT"),
    "com.ghost.rat":         ("critical", "GhostRAT"),
    "com.dendroid":          ("critical", "Dendroid — RAT toolkit"),
    "com.sliver.agent":      ("critical", "Sliver C2 Agent"),
    "com.cobalt.agent":      ("critical", "CobaltStrike Android Agent"),
    "com.metasploit":        ("critical", "Metasploit Android payload"),
    "com.dz.banker":         ("critical", "DZ Android Banker RAT"),
    # Banking trojans
    "com.sova.android":      ("critical", "SOVA Banking Trojan"),
    "com.flubot":            ("critical", "FluBot Banking Trojan"),
    "com.sharkbot":          ("critical", "SharkBot Banking Trojan"),
    "com.anatsa":            ("critical", "Anatsa Banking Trojan"),
    "com.teabot":            ("critical", "TeaBot Banking Trojan"),
    "com.aberebot":          ("critical", "AbereBot Banking Trojan"),
    "com.eventbot":          ("critical", "EventBot Banking Trojan"),
    "com.cerberus":          ("critical", "Cerberus Banking Trojan"),
    "com.gustuff":           ("critical", "Gustuff Banking Trojan"),
    "com.hydra.rat":         ("critical", "Hydra Banking Trojan"),
    "com.banker.alien":      ("critical", "AlienBot Banking Trojan"),
    "com.ginp":              ("critical", "GinP Banking Trojan"),
    "com.coper":             ("critical", "Coper Banking Trojan"),
    "com.hook.android":      ("critical", "Hook Banking RAT"),
    "com.ermac.android":     ("critical", "ERMAC Banking Trojan"),
    "com.octo.android":      ("critical", "Octo Banking Trojan"),
    "com.revcode":           ("critical", "Revcode WebMonitor RAT"),
    # Spyware / targeted surveillance
    "com.pegasus":           ("critical", "Pegasus-related indicator (NSO)"),
    "com.graphite.ios":      ("critical", "Graphite spyware indicator (Intellexa)"),
    "com.predator":          ("critical", "Predator spyware indicator"),
    "com.hermit.spyware":    ("critical", "Hermit enterprise spyware"),
    # Adware / fake apps
    "com.agent.bt":          ("high",     "Ztorg adware Trojan"),
    "com.mobisummer":        ("high",     "Mobisummer adware"),
    # MDM / monitoring
    "com.lookout.enterprise":("high",     "Lookout MDM — monitoring"),
    "com.mobileiron":        ("high",     "MobileIron MDM"),
    "com.jamf.management":   ("high",     "JAMF MDM agent"),
}



# ── Suspicious code patterns ───────────────────────────────────────────────
SUSPICIOUS_STRINGS: List[Tuple[str, str, str]] = [
    # Surveillance
    (r'getRunningProcesses|getRunningTasks|getRunningAppProcesses',
                                              "Running process enumeration",       "high"),
    (r'startRecord|MediaRecorder|AudioRecord',  "Audio recording code",            "high"),
    (r'takePicture|Camera\.open|CameraManager', "Camera capture code",             "high"),
    (r'getLastKnownLocation|requestLocationUpdates|fusedLocationClient',
                                              "Location tracking code",            "high"),
    (r'ContentResolver.*[Ss][Mm][Ss]|getContentResolver.*sms',
                                              "SMS content resolver access",       "critical"),
    (r'getSubscriberId|getImei|getImeiForSlot|getDeviceId',
                                              "IMEI / Device ID exfiltration",     "high"),
    (r'registerReceiver.*SMS_RECEIVED',       "SMS broadcast receiver",            "critical"),
    (r'abortBroadcast',                       "SMS broadcast abort — intercept",   "critical"),
    (r'AccessibilityService|onAccessibilityEvent',
                                              "Accessibility service use",         "high"),
    (r'KeyEvent|dispatchKeyEvent|onKeyDown',  "Keylogging potential",              "high"),
    (r'getClipboard|ClipboardManager',        "Clipboard access",                  "medium"),
    (r'getInstalledPackages|getInstalledApplications',
                                              "Installed app enumeration",         "medium"),
    # Code execution / loading
    (r'Runtime\.exec|ProcessBuilder|execShell',
                                              "Command execution",                 "high"),
    (r'DexClassLoader|PathClassLoader|InMemoryDexClassLoader|loadDex',
                                              "Dynamic DEX class loading",         "critical"),
    (r'loadLibrary|System\.load\(',           "Native library loading",            "medium"),
    (r'reflect|getDeclaredMethod|getDeclaredField|invoke\(',
                                              "Reflection API use",                "medium"),
    # Privilege escalation
    (r'\bsu\b|/system/bin/su|superuser|SuperUser',
                                              "Root / su access attempt",          "critical"),
    (r'chmod\s+[0-7]{3,4}|chmod\s+\+[xs]',   "Dangerous file permission change",  "high"),
    (r'mount\s+-o\s+remount|/system.*rw',     "System partition remount",          "critical"),
    # Overlay / Screen
    (r'TYPE_SYSTEM_OVERLAY|TYPE_APPLICATION_OVERLAY|TYPE_SYSTEM_ALERT',
                                              "Screen overlay attack",             "high"),
    # Device admin
    (r'setDeviceAdmin|DevicePolicyManager|lockNow\(',
                                              "Device admin / remote lock",        "critical"),
    (r'PackageInstaller|installPackage\(',    "App silent installation",           "high"),
    (r'sendTextMessage|SmsManager',           "SMS sending code",                  "high"),
    # C2 / network
    (r'\.onion\b',                            "Tor .onion address reference",      "critical"),
    (r'Tor|TorBridge|TorClient',             "Tor client / bridge code",          "high"),
    (r'[Ss]ocket\s*\(\s*PF_INET|RAW_SOCKET', "Raw socket usage",                  "high"),
    # Anti-analysis
    (r'isDebuggerConnected|android\.os\.Debug',
                                              "Anti-debug check",                  "high"),
    (r'isEmulator|Build\.FINGERPRINT.*generic|EMULATOR_ENABLED',
                                              "Anti-emulator check",               "high"),
    (r'getenv.*FRIDA|frida-gadget|frida-server',
                                              "Anti-Frida check",                  "high"),
    (r'ZipEntry|dexload|cookie.*BASE64',      "DEX-in-ZIP loader pattern",         "critical"),
    # Cryptography abuse
    (r'ECB\b|DES\b|RC4\b|MD5\b',             "Weak cryptography (ECB/DES/RC4/MD5)","medium"),
]



# ── Ad / Tracking SDKs ─────────────────────────────────────────────────────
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



# ── Suspicious native libraries ────────────────────────────────────────────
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



# ── SDK / API level CVE mapping ────────────────────────────────────────────
SDK_VULNERABILITIES: Dict[int, List[str]] = {
    21: ["CVE-2015-1474 (mediaserver RCE)", "Stagefright family"],
    22: ["CVE-2015-1474 (mediaserver RCE)", "Stagefright family"],
    23: ["CVE-2016-3861 (Janus — APK signature bypass risk)"],
    24: ["CVE-2017-0190 (binder driver UAF)"],
    25: ["CVE-2017-13218 (side-channel timing attacks)"],
    26: ["CVE-2018-9489 (WiFi broadcast exposure)"],
    27: ["CVE-2018-9489 (WiFi broadcast exposure)"],
    28: ["CVE-2019-2107 (MediaCodec UAF)", "CVE-2019-2097"],
}



# ── Dangerous intent actions ────────────────────────────────────────────────
DANGEROUS_INTENTS = {
    "android.intent.action.SEND":                 ("medium", "Data send intent"),
    "android.intent.action.SENDTO":               ("medium", "Direct message intent"),
    "android.provider.Telephony.SMS_RECEIVED":    ("critical","SMS received broadcast"),
    "android.provider.Telephony.SMS_DELIVER":     ("critical","SMS delivery broadcast"),
    "android.intent.action.BOOT_COMPLETED":       ("high",   "Boot completed receiver"),
    "android.intent.action.QUICKBOOT_POWERON":    ("high",   "Quick boot receiver"),
    "android.media.AUDIO_BECOMING_NOISY":         ("medium", "Audio state receiver"),
    "android.net.conn.CONNECTIVITY_CHANGE":       ("medium", "Network change receiver"),
    "android.intent.action.INPUT_METHOD_CHANGED": ("high",   "Input method change"),
    "android.view.InputMethod":                   ("high",   "Input method binding"),
    "android.accessibilityservice.AccessibilityService": ("critical","Accessibility binding"),
    "android.devicepolicy.action.DEVICE_OWNER_CHANGED":  ("critical","Device owner change"),
}



# ── Known C2 / malware domains (partial list) ─────────────────────────────
KNOWN_C2_PATTERNS = [
    r'[a-z0-9\-]+\.duckdns\.org',
    r'[a-z0-9\-]+\.no-ip\.(biz|com|net|org)',
    r'[a-z0-9\-]+\.ddns\.net',
    r'[a-z0-9\-]+\.ngrok\.io',
    r'[a-z0-9\-]+\.serveo\.net',
    r'[a-z0-9\-]+\.pagekite\.me',
    r'[a-z0-9\-]+\.trycloudflare\.com',
    r'[a-z0-9]{16,}\.onion',
]


_session_results: List[dict] = []

__all__ = ['AD_TRACKING_SDKS', 'Any', 'BANNER_ART', 'Counter', 'DANGEROUS_INTENTS', 'DANGEROUS_PERMISSIONS', 'Dict', 'ET', 'KNOWN_C2_PATTERNS', 'List', 'MALWARE_PACKAGES', 'Optional', 'Path', 'SDK_VULNERABILITIES', 'SECRET_PATTERNS', 'SUSPICIOUS_LIBS', 'SUSPICIOUS_STRINGS', 'ThreadPoolExecutor', 'Tuple', '__author__', '__tool__', '__version__', '__website__', '_log', '_session_results', 'argparse', 'as_completed', 'csv', 'datetime', 'defaultdict', 'hashlib', 'html', 'json', 'logging', 'math', 'os', 're', 'shutil', 'struct', 'sys', 'threading', 'time', 'traceback', 'zipfile']

