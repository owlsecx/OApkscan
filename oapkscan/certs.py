"""Who signed an app: JAR signature (v1) and the APK Signing Block (v2, v3)."""

from __future__ import annotations

import datetime
import hashlib
import struct
from typing import Any, Dict, List, Optional, Tuple

_NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
          "1.2.840.113549.1.9.1": "E"}
_ALGORITHMS = {"1.2.840.113549.1.1.4": "md5", "1.2.840.113549.1.1.5": "sha1", "1.2.840.113549.1.1.11": "sha256",
               "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512", "1.2.840.113549.1.1.10": "rsa-pss",
               "1.2.840.10040.4.3": "sha1", "2.16.840.1.101.3.4.3.2": "sha256",
               "1.2.840.10045.4.1": "sha1", "1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512"}
_V2, _V3, _V31 = 0x7109871a, 0xf05368c0, 0x1b93ad61


def _tlv(data: bytes, at: int) -> Tuple[int, bytes, int]:
    """(tag, content, next position); raises IndexError or ValueError"""
    tag, n = data[at], data[at + 1]
    at += 2
    if n & 0x80:
        size = n & 0x7F
        if not 0 < size < 5:
            raise ValueError("length")
        n = int.from_bytes(data[at:at + size], "big")
        at += size
    if at + n > len(data):
        raise ValueError("cut off")
    return tag, data[at:at + n], at + n


def _items(data: bytes) -> List[Tuple[int, bytes]]:
    out, at = [], 0
    while at < len(data):
        tag, content, at = _tlv(data, at)
        out.append((tag, content))
    return out


def _oid(raw: bytes) -> str:
    parts, n = [str(min(raw[0] // 40, 2)), str(raw[0] - 40 * min(raw[0] // 40, 2))], 0
    for b in raw[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(n))
            n = 0
    return ".".join(parts)


def _name(raw: bytes) -> str:
    out = []
    for _, rdn in _items(raw):
        for _, pair in _items(rdn):
            (_, oid), (tag, value) = _items(pair)[:2]
            key = _NAMES.get(_oid(oid), _oid(oid))
            out.append(f"{key}={value.decode('utf-16-be' if tag == 0x1E else 'utf-8', 'replace')}")
    return ", ".join(out)


def _time(tag: int, raw: bytes) -> datetime.datetime:
    text = raw.decode("ascii").rstrip("Z")
    if tag == 0x17:
        text = ("19" if int(text[:2]) >= 50 else "20") + text
    return datetime.datetime.strptime(text[:14].ljust(14, "0"), "%Y%m%d%H%M%S").replace(tzinfo=datetime.timezone.utc)


def certificate(der: bytes) -> Dict[str, Any]:
    """Raises ValueError if it is none."""
    try:
        cert = _items(_tlv(der, 0)[1])
        tbs = _items(cert[0][1])
        if tbs[0][0] == 0xA0:                   # version
            tbs = tbs[1:]
        start, end = (_time(*x) for x in _items(tbs[3][1])[:2])
        return {"subject": _name(tbs[4][1]), "issuer": _name(tbs[2][1]), "serial": f"{int.from_bytes(tbs[0][1], 'big'):x}",
                "valid_from": start.isoformat(), "valid_to": end.isoformat(),
                "self_signed": tbs[2][1] == tbs[4][1], "expired": end < datetime.datetime.now(datetime.timezone.utc),
                "sig_algo": _ALGORITHMS.get(_oid(_items(cert[1][1])[0][1]), _oid(_items(cert[1][1])[0][1])),
                "sha1": hashlib.sha1(der).hexdigest(), "sha256": hashlib.sha256(der).hexdigest()}
    except (IndexError, ValueError, UnicodeError) as e:
        raise ValueError(f"not a certificate: {e}") from e


def pkcs7_certificates(raw: bytes) -> List[bytes]:
    """The certificates inside META-INF/*.RSA"""
    try:
        signed = _items(_items(_tlv(raw, 0)[1])[1][1])[0][1]
        block = next(content for tag, content in _items(signed) if tag == 0xA0)
        out, at = [], 0
        while at < len(block):
            _, _, end = _tlv(block, at)
            out.append(block[at:end])
            at = end
        return out
    except (IndexError, ValueError, StopIteration):
        return []


def _prefixed(data: bytes) -> List[bytes]:
    """A list of pieces, each with its length in front"""
    out, at = [], 0
    while at + 4 <= len(data):
        n = struct.unpack_from("<I", data, at)[0]
        if at + 4 + n > len(data):
            break
        out.append(data[at + 4:at + 4 + n])
        at += 4 + n
    return out


def signing_block(path: str) -> Dict[int, bytes]:
    """{number: value} of the block in front of the central directory"""
    with open(path, "rb") as f:
        size = f.seek(0, 2)
        f.seek(max(0, size - 65557))
        tail = f.read()
        at = tail.rfind(b"PK\x05\x06")
        if at < 0 or at + 20 > len(tail):
            return {}
        directory = struct.unpack_from("<I", tail, at + 16)[0]
        if directory < 32 or directory > size:
            return {}
        f.seek(directory - 24)
        n, magic = struct.unpack("<Q16s", f.read(24))
        if magic != b"APK Sig Block 42" or not 24 <= n <= directory - 8:
            return {}
        f.seek(directory - n)
        block = f.read(n - 24)
    out, at = {}, 0
    while at + 12 <= len(block):
        length, number = struct.unpack_from("<QI", block, at)
        if length < 4 or at + 8 + length > len(block):
            break
        out[number] = block[at + 12:at + 8 + length]
        at += 8 + length
    return out


def _signer_certificates(value: bytes) -> List[bytes]:
    out = []
    for signers in _prefixed(value):
        for signer in _prefixed(signers):
            parts = _prefixed(signer)
            signed = _prefixed(parts[0]) if parts else []
            if len(signed) > 1:
                out += _prefixed(signed[1])
    return out


def signatures(path: str, jar_files: List[Tuple[str, bytes]]) -> Dict[str, Any]:
    """schemes, certificates and what could not be read. The signatures themselves are not checked."""
    schemes: Dict[str, bool] = {"v1_jar": bool(jar_files), "v2_apk": False, "v3_apk": False}
    found: List[Tuple[str, bytes]] = [(name, der) for name, raw in jar_files for der in pkcs7_certificates(raw)[:1]]
    block = signing_block(path)
    for number, key, label in ((_V2, "v2_apk", "v2"), (_V3, "v3_apk", "v3"), (_V31, "v3_apk", "v3.1")):
        if number in block:
            schemes[key] = True
            found += [(f"APK Signing Block {label}", der) for der in _signer_certificates(block[number])[:1]]
    certs: List[Dict[str, Any]] = []
    unread = [name for name, raw in jar_files if not pkcs7_certificates(raw)]
    for name, der in found:
        try:
            cert = certificate(der)
        except ValueError:
            unread.append(name)
            continue
        same = next((c for c in certs if c["sha256"] == cert["sha256"]), None)
        if same:
            same["from"].append(name)
        else:
            certs.append({"from": [name], **cert})
    return {"schemes": schemes, "certificates": certs, "unread": unread}


def main_certificate(signing: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Android goes by the newest scheme"""
    return max(signing["certificates"], key=lambda c: max((3 if "v3" in n else 2 if "v2" in n else 1) for n in c["from"]), default=None)
