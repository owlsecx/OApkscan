from .common import *  # noqa: F401,F403




# ═══════════════════════════════════════════════════════════════════════════
#   APP FILE HANDLER
# ═══════════════════════════════════════════════════════════════════════════

class AppFile:
    def __init__(self, path: str):
        self.path       = path
        self.name       = Path(path).name
        self.size       = os.path.getsize(path)
        self.ext        = Path(path).suffix.lower()
        self.is_apk     = self.ext in (".apk", ".xapk", ".aab")
        self.is_ipa     = self.ext == ".ipa"
        self._zip       : Optional[zipfile.ZipFile] = None
        self._namelist  : List[str] = []
        self._hashes    : Dict[str, str] = {}

    # Zip-bomb / Zip-slip limits
    MAX_MEMBERS     = 50_000
    MAX_MEMBER_SIZE = 80 * 1024 * 1024   # 80 MB per entry
    MAX_TOTAL_UNCOMP = 512 * 1024 * 1024  # 512 MB uncompressed total
    MAX_RATIO       = 100                # compression ratio ceiling

    def _safe_namelist(self, zf: zipfile.ZipFile) -> List[str]:
        """Filter ZipSlip paths and reject zip-bomb archives."""
        names: List[str] = []
        total_uncomp = 0
        infos = zf.infolist()
        if len(infos) > self.MAX_MEMBERS:
            raise ValueError(f"Too many archive members ({len(infos)} > {self.MAX_MEMBERS})")
        for info in infos:
            name = info.filename
            # ZipSlip: reject absolute / parent traversal
            if name.startswith("/") or name.startswith("\\") or ".." in Path(name).parts:
                _log.warning("Skipping ZipSlip path: %s", name)
                continue
            if info.file_size > self.MAX_MEMBER_SIZE:
                _log.warning("Skipping oversized member %s (%s bytes)", name, info.file_size)
                continue
            if info.compress_size > 0 and (info.file_size / max(info.compress_size, 1)) > self.MAX_RATIO:
                _log.warning("Skipping high-ratio member (possible zip-bomb): %s", name)
                continue
            total_uncomp += info.file_size
            if total_uncomp > self.MAX_TOTAL_UNCOMP:
                raise ValueError("Archive uncompressed size exceeds safety limit")
            names.append(name)
        return names

    def open(self) -> bool:
        try:
            self._zip      = zipfile.ZipFile(self.path, "r")
            self._namelist = self._safe_namelist(self._zip)
            return True
        except (zipfile.BadZipFile, Exception) as e:
            _log.warning("Cannot open ZIP: %s — %s", self.path, e)
            return False

    def close(self):
        if self._zip:
            try: self._zip.close()
            except: pass
            self._zip = None

    def namelist(self) -> List[str]:
        return self._namelist

    def read(self, name: str, maxsize: int = 0) -> bytes:
        if not self._zip: return b""
        # Enforce ZipSlip deny even if caller passes a raw name
        if name.startswith("/") or ".." in Path(name).parts:
            _log.warning("Blocked ZipSlip read: %s", name)
            return b""
        if name not in self._namelist:
            return b""
        try:
            info = self._zip.getinfo(name)
            limit = maxsize if maxsize else self.MAX_MEMBER_SIZE
            if info.file_size > limit:
                # Stream only the allowed prefix
                with self._zip.open(name) as zf:
                    return zf.read(limit)
            data = self._zip.read(name)
            return data[:limit] if maxsize else data
        except Exception as e:
            _log.debug("read(%s): %s", name, e)
            return b""

    def read_text(self, name: str, encoding: str = "utf-8") -> str:
        raw = self.read(name)
        return raw.decode(encoding, errors="ignore") if raw else ""

    def find(self, pattern: str) -> List[str]:
        return [n for n in self._namelist if re.search(pattern, n, re.I)]

    def hash(self, algo: str = "sha256") -> str:
        if algo in self._hashes:
            return self._hashes[algo]
        h = hashlib.new(algo)
        try:
            with open(self.path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            self._hashes[algo] = h.hexdigest()
        except Exception:
            self._hashes[algo] = ""
        return self._hashes[algo]

    @property
    def sha256(self) -> str: return self.hash("sha256")
    @property
    def sha1(self)   -> str: return self.hash("sha1")
    @property
    def md5(self)    -> str: return self.hash("md5")

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *_):
        self.close()
