from __future__ import annotations

import os
import sys
from typing import Any

from .identity import __author__, __version__, __website__

BANNER = r"""
   ██████╗  █████╗ ██████╗ ██╗  ██╗███████╗ ██████╗ █████╗ ███╗
  ██╔═══██╗██╔══██╗██╔══██╗██║ ██╔╝██╔════╝██╔════╝██╔══██╗████╗
  ██║   ██║███████║██████╔╝█████╔╝ ███████╗██║     ███████║██╔██╗
  ██║   ██║██╔══██║██╔═══╝ ██╔═██╗ ╚════██║██║     ██╔══██║██║╚█╗
  ╚██████╔╝██║  ██║██║     ██║  ██╗███████║╚██████╗██║  ██║██║ ╚╝
   ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝
"""


class C:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"
    ORANGE = "\033[38;5;214m"
    GRAY = "\033[38;5;245m"


_STATE = {"on": sys.stdout.isatty() and not os.environ.get("NO_COLOR")}


def colours_off() -> None:
    _STATE["on"] = False


def c(text: Any, *codes: str) -> str:
    return "".join(codes) + str(text) + C.RESET if _STATE["on"] else str(text)


def banner() -> None:
    print(c(BANNER, C.CYAN))
    print(c(f"  APK / IPA Static Analysis Engine  v{__version__}", C.MAGENTA + C.BOLD))
    print(c("  Permissions · Secrets · Malware · Packers · Signatures · Addresses", C.WHITE))
    print()
    print(c("  Author  : ", C.GRAY) + c(__author__, C.CYAN) + c("   ·   Website : ", C.GRAY) + c(__website__, C.CYAN))
    print(c("─" * 72, C.CYAN))


HELP = (
    ("MENU", ("[1] Scan APK / IPA    one file", "[2] Batch Scan        a folder and everything below it",
              "[3] Permission Ref    tracked Android permissions", "[4] Secret Patterns   what counts as a key",
              "[5] Statistics        of this session", "[6] Compare           two results of this session",
              "[7] Certs / Heatmap   signatures and permissions of a result", "[E] Export  [V] VirusTotal key  [0] Exit")),
    ("ANDROID (.apk .aab .xapk .apks .apkm)", ("Permissions and what they allow together", "Services for accessibility and administrator rights",
              "Methods the code refers to: SMS, screen, further code …", "Names of known malware in package and classes",
              "Packers, missing or encrypted code, misleading archives", "Signature schemes v1 to v3 and their certificates", "Network security configuration")),
    ("iOS (.ipa)", ("Privacy keys, entitlements out of the signature", "Enterprise profiles, injected libraries", "Processors, App Store encryption")),
    ("BOTH", ("Keys and passwords, servers by number, dynamic name, Tor",)),
    ("SCORE", (" 0-14   CLEAN        nothing that stands out", "15-34   LOW RISK     minor points", "35-59   SUSPICIOUS   look closer",
               "60-79   HIGH RISK    behaves like malware", "80-100  MALICIOUS    known by name", "NOT JUDGED           could not be read")),
    ("COMMAND LINE", ("OApkscan -f app.apk [-o report.html]", "OApkscan -d FOLDER --min-score 35 -o all.json", "OApkscan --help shows every option",
                      "Exit: 0 fine, 3 SUSPICIOUS or worse, 1 not judged, 2 option")),
)


def show_help() -> None:
    width = 68
    print("\n" + c("╔" + "═" * width + "╗", C.CYAN))
    for title, lines in HELP:
        print(c("║", C.CYAN) + c(f"  ┌─ {title}".ljust(width), C.YELLOW + C.BOLD) + c("║", C.CYAN))
        for line in lines:
            print(c("║", C.CYAN) + c(f"  │  {line}".ljust(width), C.WHITE) + c("║", C.CYAN))
        print(c("║", C.CYAN) + " " * width + c("║", C.CYAN))
    print(c("╚" + "═" * width + "╝", C.CYAN))


def clear() -> None:
    if sys.stdout.isatty():
        print("\033[H\033[2J", end="", flush=True)


def pause() -> None:
    input(c("\n  [↩] Press Enter to return to menu…", C.YELLOW))


def print_header(title: str) -> None:
    print("\n" + c("─" * 72, C.CYAN))
    print(c(f"  {title}", C.BOLD + C.CYAN))
    print(c("─" * 72, C.CYAN))


def section(title: str) -> None:
    print("\n" + c(f"  ┌─ {title}", C.YELLOW + C.BOLD))


def line(text: str) -> None:
    print(f"  {c('│', C.YELLOW)}  {text}")


def field(name: str, value: Any, width: int = 14) -> None:
    if value not in ("", None):
        line(c((name + ":").ljust(width), C.CYAN) + " " + c(value, C.WHITE))
