from __future__ import annotations

import logging
import math
import re
from collections import Counter
from typing import Any, List, Optional

_log = logging.getLogger("oapkscan")


def setup_logging(level: str = "warning", logfile: Optional[str] = None) -> None:
    """Raises OSError if the file cannot be written."""
    h = logging.StreamHandler()
    h.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    _log.addHandler(h)
    if logfile:
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        _log.addHandler(fh)
    _log.setLevel(level.upper())


def plain(text: Any) -> str:
    """Names inside an app may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))


def harmless(value: Any) -> Any:
    if isinstance(value, str):
        return plain(value)
    if isinstance(value, dict):
        return {plain(k): harmless(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [harmless(v) for v in value]
    return value if value is None or isinstance(value, (int, float, bool)) else plain(value)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in Counter(data).values())


def text_runs(data: bytes, minimum: int = 6) -> List[str]:
    """Readable texts, those with two bytes per letter too; a text file stays in one piece"""
    if b"\0" not in data:
        try:
            return [data.decode("utf-8")]
        except UnicodeDecodeError:
            pass
    out = [m.decode("ascii") for m in re.findall(rb"[ -~]{%d,}" % minimum, data)]
    return out + [m[::2].decode("ascii") for m in re.findall(rb"(?:[ -~]\0){%d,}" % minimum, data)]


def fmt_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"
