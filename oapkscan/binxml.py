"""Android's compiled XML, as packed into .apk (binary XML) and .aab (protocol buffers)."""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterator, List, Optional, Tuple

# Android goes by these numbers; the names beside them can be forged or empty
ATTRIBUTE_IDS = {
    0x01010003: "name", 0x01010006: "permission", 0x0101000f: "debuggable", 0x01010010: "exported",
    0x01010018: "authorities", 0x01010027: "scheme", 0x01010028: "host", 0x0101020c: "minSdkVersion",
    0x01010270: "targetSdkVersion", 0x0101021b: "versionCode", 0x0101021c: "versionName",
    0x01010280: "allowBackup", 0x010104ec: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig",
    0x0101000e: "enabled", 0x01010202: "targetActivity",
}

MAX_DEPTH = 200


class XmlError(ValueError):
    pass


def _length8(data: bytes, at: int) -> Tuple[int, int]:
    n = data[at]
    return (((n & 0x7F) << 8) | data[at + 1], at + 2) if n & 0x80 else (n, at + 1)


def string_pool(data: bytes, start: int) -> List[str]:
    """The texts of a string pool chunk; what is damaged becomes an empty text."""
    header, _size, count, _styles, flags, strings = struct.unpack_from("<HIIIII", data, start + 2)
    size = struct.unpack_from("<I", data, start + 4)[0]
    count = min(count, max(0, (min(size, len(data) - start) - header)) // 4)
    out = []
    for i in range(count):
        try:
            at = start + strings + struct.unpack_from("<I", data, start + header + 4 * i)[0]
            if flags & 0x100:
                _chars, at = _length8(data, at)
                n, at = _length8(data, at)
                out.append(data[at:at + n].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", data, at)[0]
                at += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, at)[0]
                    at += 2
                out.append(data[at:at + 2 * n].decode("utf-16-le", "replace"))
        except (struct.error, IndexError):
            out.append("")
    return out


def _value(kind: int, value: int, strings: List[str]) -> str:
    if kind == 0x03:
        return strings[value] if value < len(strings) else ""
    if kind == 0x12:
        return "true" if value else "false"
    if kind == 0x01:
        return f"@0x{value:08x}"
    if kind == 0x11:
        return f"0x{value:x}"
    return str(value - (1 << 32) if value >> 31 else value)


def parse_binary(data: bytes) -> ET.Element:
    """Tree with plain names. Raises XmlError if there is no element in it."""
    strings: List[str] = []
    ids: List[int] = []
    root: Optional[ET.Element] = None
    stack: List[ET.Element] = []
    at = 8
    text = lambda i: strings[i] if 0 <= i < len(strings) else ""
    try:
        while at + 8 <= len(data):
            kind, _header, size = struct.unpack_from("<HHI", data, at)
            if size < 8:
                break
            if kind == 0x0001 and not strings:
                strings = string_pool(data, at)
            elif kind == 0x0180:
                ids = list(struct.unpack_from(f"<{min(size, len(data) - at) // 4 - 2}I", data, at + 8))
            elif kind == 0x0102:
                _ns, name, first, width, count = struct.unpack_from("<IIHHH", data, at + 16)
                node = ET.Element(text(name) or "unnamed")
                for i in range(count):
                    _ans, key, raw, _size, vtype, value = struct.unpack_from("<IIIHxBI", data, at + 16 + first + i * max(width, 20))
                    label = ATTRIBUTE_IDS.get(ids[key]) if key < len(ids) else None
                    node.set(label or text(key) or f"attribute{key}", _value(vtype, value, strings) if vtype != 0x03 or raw == 0xFFFFFFFF else text(raw))
                if stack:
                    stack[-1].append(node)
                elif root is None:
                    root = node
                if len(stack) < MAX_DEPTH:
                    stack.append(node)
            elif kind == 0x0103 and stack:
                stack.pop()
            elif kind == 0x0104 and stack:
                stack[-1].text = text(struct.unpack_from("<I", data, at + 16)[0])
            at += size
    except struct.error:
        pass                                    # cut off: what was read before stays
    if root is None:
        raise XmlError("no element in it")
    return root


# ── protocol buffers ──

def _fields(data: bytes) -> Iterator[Tuple[int, Any]]:
    at = 0

    def varint() -> int:
        nonlocal at
        out = shift = 0
        while True:
            b = data[at]
            at += 1
            out |= (b & 0x7F) << shift
            if not b & 0x80:
                return out
            shift += 7
    while at < len(data):
        key = varint()
        wire = key & 7
        if wire == 0:
            yield key >> 3, varint()
        elif wire == 2:
            n = varint()
            if at + n > len(data):
                raise XmlError("cut off")
            yield key >> 3, data[at:at + n]
            at += n
        elif wire in (1, 5):
            at += 8 if wire == 1 else 4
        else:
            raise XmlError("not a protocol buffer")


def _proto_node(data: bytes, depth: int) -> Optional[ET.Element]:
    if depth > MAX_DEPTH:
        raise XmlError("nested too deep")
    element = next((v for k, v in _fields(data) if k == 1), None)
    if not isinstance(element, bytes):
        return None
    name, attrs, children = "", {}, []
    for k, v in _fields(element):
        if k == 3:
            name = v.decode("utf-8", "replace")
        elif k == 4:
            a: Dict[int, Any] = dict(_fields(v))
            label = ATTRIBUTE_IDS.get(a.get(5, 0)) or a.get(2, b"").decode("utf-8", "replace")
            attrs[label] = a.get(3, b"").decode("utf-8", "replace")
        elif k == 5:
            child = _proto_node(v, depth + 1)
            if child is not None:
                children.append(child)
    node = ET.Element(name, attrs)
    node.extend(children)
    return node


def parse_proto(data: bytes) -> ET.Element:
    try:
        node = _proto_node(data, 0)
    except (IndexError, AttributeError, UnicodeError) as e:
        raise XmlError(f"not a protocol buffer: {e}") from e
    if node is None:
        raise XmlError("no element in it")
    return node


def parse_any(data: bytes) -> ET.Element:
    """Compiled, protocol buffer or plain text"""
    if data.lstrip()[:1] == b"<":
        if b"<!ENTITY" in data:
            raise XmlError("entities are not read")
        try:
            root = ET.fromstring(data)
        except ET.ParseError as e:
            raise XmlError(str(e)) from e
        for node in root.iter():
            node.tag = str(node.tag).rsplit("}", 1)[-1]
            for k in list(node.attrib):
                if "}" in k:
                    node.set(k.rsplit("}", 1)[1], node.attrib.pop(k))
        return root
    if data[4:8] and struct.unpack_from("<H", data, 2)[0] == 8 and b"\x01\x00" == data[8:10]:
        return parse_binary(data)
    try:
        return parse_proto(data)
    except XmlError:
        return parse_binary(data)
