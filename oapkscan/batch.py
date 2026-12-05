from .common import *  # noqa: F401,F403
from .apk import APKAnalyser
from .ipa import IPAAnalyser
from .ui import C, _progress_bar, c
from .util import _truncate




# ═══════════════════════════════════════════════════════════════════════════
#   BATCH SCANNER  (multi-threaded)
# ═══════════════════════════════════════════════════════════════════════════

class BatchScanner:
    SUPPORTED = {".apk", ".xapk", ".ipa", ".aab"}

    def __init__(self):
        self.apk = APKAnalyser()
        self.ipa = IPAAnalyser()
        self._lock = threading.Lock()

    def scan_directory(self, path: str, min_score: int = 0,
                       threads: int = 4) -> list:
        files   = [f for f in Path(path).rglob("*")
                   if f.suffix.lower() in self.SUPPORTED]
        total   = len(files)
        results = []
        done    = [0]

        print(c(f"\n  [✔] Found {total} app file(s) in {path}\n", C.GREEN))

        def _worker(fp: Path):
            try:
                r = (self.apk.analyse(str(fp))
                     if fp.suffix.lower() in (".apk", ".xapk", ".aab")
                     else self.ipa.analyse(str(fp)))
                return r
            except Exception as e:
                _log.error("scan %s: %s", fp.name, e)
                return {"file": fp.name, "path": str(fp), "risk_score": 0,
                        "verdict": "ERROR", "findings": [], "error": str(e)}

        with ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(_worker, f): f for f in files}
            for fut in as_completed(futures):
                fp = futures[fut]
                r  = fut.result()
                with self._lock:
                    done[0] += 1
                    pbar = _progress_bar(done[0], total)
                    sc   = r.get("risk_score", 0)
                    clr  = (C.RED + C.BOLD if sc >= 80 else C.RED if sc >= 60
                            else C.YELLOW if sc >= 35 else C.GREEN)
                    verdict = r.get("verdict", "ERROR")
                    fname   = _truncate(fp.name, 42)
                    print(f"  {pbar}  {c(verdict, clr):<14}  {c(fname, C.DIM)}")
                    if r.get("risk_score", 0) >= min_score:
                        results.append(r)

        return sorted(results, key=lambda x: x.get("risk_score", 0), reverse=True)
