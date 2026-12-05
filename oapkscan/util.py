from .common import *  # noqa: F401,F403



# ── Optional / enhanced imports ────────────────────────────────────────────
def _try_import(mod: str):
    try:    return __import__(mod)
    except ImportError: return None



def setup_logging(level: str = "WARNING", logfile: Optional[str] = None):
    fmt = logging.Formatter("[%(levelname)s] %(message)s")
    h   = logging.StreamHandler()
    h.setFormatter(fmt)
    _log.addHandler(h)
    if logfile:
        fh = logging.FileHandler(logfile)
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        _log.addHandler(fh)
    _log.setLevel(getattr(logging, level.upper(), logging.WARNING))



def _entropy(data: bytes) -> float:
    if not data: return 0.0
    freq  = Counter(data)
    total = len(data)
    return -sum((cnt / total) * math.log2(cnt / total) for cnt in freq.values() if cnt)



def _fmt_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024: return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"



def _truncate(s: str, n: int = 55) -> str:
    return s[:n] + "…" if len(s) > n else s




# ═══════════════════════════════════════════════════════════════════════════
#   REPORT EXPORTERS
# ═══════════════════════════════════════════════════════════════════════════

def _clean(results: list) -> list:
    return [{k: v for k, v in r.items() if k != "_rs"} for r in results]
