from __future__ import annotations

import json
from datetime import date
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Dict, List, Tuple

# ═══════════════════════════════════════════════════════════════
# ACCEPTED FINDINGS
# ═══════════════════════════════════════════════════════════════

# One JSON list; each entry accepts one rule in some places:
#   {"rule": "secret", "where": "*", "reason": "...", "expires": "2027-06-30"}
# "where" may use * and ?; "expires" is optional. Accepted findings stay listed.


def load_accepted(path: str) -> List[Dict[str, str]]:
    """Read and check an accepted-findings file; raises ValueError / OSError."""
    text = Path(path).expanduser().read_text(encoding="utf-8-sig")
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON ({e})") from None
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a list of entries")
    for i, e in enumerate(data, 1):
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str) and e[k].strip()
                                              for k in ("rule", "where", "reason")):
            raise ValueError(f"{path}: entry {i} needs rule, where and reason")
        if e.get("expires"):
            try:
                date.fromisoformat(str(e["expires"]))
            except ValueError:
                raise ValueError(f"{path}: entry {i}: expires must be YYYY-MM-DD") from None
    return data


def _matches(entry: Dict[str, str], f: Any) -> bool:
    return entry["rule"].strip().lower() == f["rule"] and any(
        fnmatchcase(str(text), entry["where"].strip()) for text in (f["app"], f["file"], f["sha256"], f["detail"]) if text)


def split_accepted(findings: List[Any], entries: List[Dict[str, str]]) -> Tuple[List[Any], List[Tuple[Any, Dict[str, str]]], List[str]]:
    """(findings that count, accepted ones with their entry, notes about the list)."""
    today  = date.today().isoformat()
    active = [e for e in entries if not e.get("expires") or str(e["expires"]) >= today]
    notes  = [f"acceptance expired on {e['expires']}: {e['rule']} {e['where']}" for e in entries if e not in active]
    kept: List[Any] = []
    accepted: List[Tuple[Any, Dict[str, str]]] = []
    for f in findings:
        hit = next((e for e in active if _matches(e, f)), None)
        if hit:
            accepted.append((f, hit))
        else:
            kept.append(f)
    used   = [e for _, e in accepted]
    notes += [f"acceptance matched nothing: {e['rule']} {e['where']}" for e in active if e not in used]
    return kept, accepted, notes
