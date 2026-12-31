"""An app file: a ZIP archive that is not trusted."""

from __future__ import annotations

import hashlib
import re
import zipfile
import zlib
from pathlib import Path
from typing import Dict, List


class NotAnApp(ValueError):
    """The file cannot be judged; the text says why."""


class AppFile:
    MAX_MEMBERS = 100_000
    MAX_MEMBER_SIZE = 150 * 1024 * 1024
    MAX_TOTAL = 1024 * 1024 * 1024              # read from one archive altogether

    def __init__(self, path: str) -> None:
        """Raises NotAnApp or OSError"""
        self.path = path
        self.name = Path(path).name
        self.size = Path(path).stat().st_size
        self.unread: List[str] = []             # "name: why"
        self.tricks: List[str] = []             # what an ordinary build does not do
        self._used = 0
        self._cache: Dict[str, bytes] = {}
        try:
            self._zip = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, ValueError, NotImplementedError, EOFError) as e:
            raise NotAnApp(f"no readable ZIP archive: {e}") from e
        infos = self._zip.infolist()
        if len(infos) > self.MAX_MEMBERS:
            self.close()
            raise NotAnApp(f"{len(infos):,} files in it, more than {self.MAX_MEMBERS:,}")
        self._info: Dict[str, zipfile.ZipInfo] = {}
        locked = double = 0
        for info in infos:
            double += info.filename in self._info
            if info.flag_bits & 1:              # Android does not care about this mark, unpackers do
                info.flag_bits &= ~1
                locked += 1
            self._info[info.filename] = info
        if locked:
            self.tricks.append(f"{locked} file(s) are marked as encrypted, which only confuses other programs than Android")
        if double:
            self.tricks.append(f"{double} name(s) occur more than once")

    def close(self) -> None:
        self._zip.close()

    def __enter__(self) -> "AppFile":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def namelist(self) -> List[str]:
        return list(self._info)

    def find(self, pattern: str) -> List[str]:
        rx = re.compile(pattern, re.I)
        return [n for n in self._info if rx.search(n)]

    def size_of(self, name: str) -> int:
        return self._info[name].file_size

    def read(self, name: str) -> bytes:
        """Empty, and noted, if it cannot be read"""
        info = self._info.get(name)
        if info is None or info.is_dir():
            return b""
        if name in self._cache:
            return self._cache[name]
        limit = min(self.MAX_MEMBER_SIZE, self.MAX_TOTAL - self._used)
        try:
            with self._zip.open(info) as f:
                data = f.read(limit + 1)
        except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, OSError, EOFError, ValueError) as e:
            self.unread.append(f"{name}: {e}")
            return b""
        if len(data) > limit:
            self.unread.append(f"{name}: larger than the limit, only the first {limit:,} bytes were looked at")
            data = data[:limit]
        self._used += len(data)
        if len(data) < 4 * 1024 * 1024:
            self._cache[name] = data
        return data


def file_hashes(path: str) -> Dict[str, str]:
    sums = {n: hashlib.new(n) for n in ("sha256", "sha1", "md5")}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            for h in sums.values():
                h.update(chunk)
    return {n: h.hexdigest() for n, h in sums.items()}
