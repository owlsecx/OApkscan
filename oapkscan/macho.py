"""What an iOS program says about itself: processors, encryption, entitlements."""

from __future__ import annotations

import plistlib
import struct
from typing import Any, Dict, List, Tuple
from xml.parsers.expat import ExpatError

_CPU = {0x0100000C: "arm64", 12: "armv7", 0x01000007: "x86_64", 7: "i386", 0x0200000C: "arm64_32"}


def is_macho(head: bytes) -> bool:
    return head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") or head[:4] == b"\xca\xfe\xba\xbe" and 0 < int.from_bytes(head[4:8], "big") < 20


def _slices(data: bytes) -> List[Tuple[int, int]]:
    if data[:4] != b"\xca\xfe\xba\xbe":
        return [(0, len(data))]
    n = struct.unpack_from(">I", data, 4)[0]
    return [struct.unpack_from(">II", data, 16 + 20 * i) for i in range(n) if 28 + 20 * i <= len(data)]


def read_macho(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"architectures": [], "encrypted": False, "entitlements": {}, "libraries": []}
    for start, size in _slices(data):
        part = data[start:start + size]
        if part[:4] not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") or len(part) < 32:
            continue
        wide = part[:1] == b"\xcf"
        cpu, _sub, _type, count = struct.unpack_from("<4I", part, 4)
        out["architectures"].append(_CPU.get(cpu, f"cpu {cpu:#x}"))
        at = 32 if wide else 28
        for _ in range(min(count, 5000)):
            if at + 8 > len(part):
                break
            cmd, length = struct.unpack_from("<II", part, at)
            if length < 8:
                break
            if cmd in (0x21, 0x2C) and at + 20 <= len(part):
                out["encrypted"] = out["encrypted"] or struct.unpack_from("<I", part, at + 16)[0] != 0
            elif cmd & 0x7FFFFFFF in (0x0C, 0x18, 0x1F) and at + 12 <= len(part):
                name = part[at + struct.unpack_from("<I", part, at + 8)[0]:at + length].split(b"\0")[0].decode("utf-8", "replace")
                if name not in out["libraries"]:
                    out["libraries"].append(name)
            elif cmd == 0x1D and at + 16 <= len(part):
                off, n = struct.unpack_from("<II", part, at + 8)
                out["entitlements"].update(_entitlements(part[off:off + n]))
            at += length
    return out


def _entitlements(signature: bytes) -> Dict[str, Any]:
    at = signature.find(b"\xfa\xde\x71\x71")
    if at < 0 or at + 8 > len(signature):
        return {}
    return read_plist(signature[at + 8:at + struct.unpack_from(">I", signature, at + 4)[0]])


def read_plist(data: bytes) -> Dict[str, Any]:
    """Empty if it is none"""
    try:
        out = plistlib.loads(data)
    except (plistlib.InvalidFileException, ValueError, ExpatError, OverflowError, IndexError, struct.error, AttributeError, TypeError, KeyError, RecursionError):
        return {}
    return out if isinstance(out, dict) else {}


def profile_plist(data: bytes) -> Dict[str, Any]:
    """The readable part inside a signed .mobileprovision"""
    a, b = data.find(b"<?xml"), data.find(b"</plist>")
    return read_plist(data[a:b + 8]) if 0 <= a < b else {}
