"""Names and texts of a DEX file, read from its own tables."""

from __future__ import annotations

import struct
from typing import List, Set, Tuple


class DexError(ValueError):
    pass


class Dex:
    def __init__(self, data: bytes) -> None:
        if data[:4] != b"dex\n" or len(data) < 112:
            raise DexError("no DEX header")
        order = "<" if data[40:44] == b"\x78\x56\x34\x12" else ">"
        head = struct.unpack_from(order + "14I", data, 56)
        self.cut = struct.unpack_from(order + "I", data, 32)[0] > len(data)
        self.strings: List[str] = []

        def table(count: int, offset: int, width: int) -> memoryview:
            count = min(count, max(0, len(data) - offset) // width)
            return memoryview(data)[offset:offset + count * width]

        for (at,) in struct.iter_unpack(order + "I", table(head[0], head[1], 4)):
            while at < len(data) and data[at] & 0x80:       # length in letters, not needed
                at += 1
            end = data.find(b"\0", at + 1)
            self.strings.append(data[at + 1:end].decode("utf-8", "replace") if 0 <= end else "")
        text = lambda i: self.strings[i] if i < len(self.strings) else ""
        types = [text(i) for (i,) in struct.iter_unpack(order + "I", table(head[2], head[3], 4))]
        name = lambda i: types[i][1:-1].replace("/", ".") if i < len(types) and types[i][:1] == "L" else ""
        self.types: Set[str] = {t[1:-1].replace("/", ".") for t in types if t[:1] == "L"}
        # what is called or could be called: (class, method)
        self.methods: Set[Tuple[str, str]] = {(name(c), text(m)) for c, _p, m in struct.iter_unpack(order + "HHI", table(head[8], head[9], 8))}
        # classes that this file brings along
        self.classes: Set[str] = {name(c[0]) for c in struct.iter_unpack(order + "8I", table(head[10], head[11], 32))}
