"""How findings become a score and a verdict."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

from .ui import C

THRESHOLDS = [(80, "MALICIOUS"), (60, "HIGH RISK"), (35, "SUSPICIOUS"), (15, "LOW RISK"), (0, "CLEAN")]
VERDICT_COLORS = {"MALICIOUS": C.RED + C.BOLD, "HIGH RISK": C.RED, "SUSPICIOUS": C.ORANGE, "LOW RISK": C.YELLOW,
                  "CLEAN": C.GREEN + C.BOLD, "NOT JUDGED": C.YELLOW}
SEV_COLORS = {"critical": C.RED + C.BOLD, "high": C.RED, "medium": C.YELLOW, "low": C.GREEN, "info": C.CYAN}
SEVERITIES = list(SEV_COLORS)

# what many ordinary apps have too can only add so much, however often it occurs
CAPS = {"permission": 20, "code": 20, "secret": 25, "address": 20, "component": 10}


class RiskScore:
    def __init__(self) -> None:
        self.findings: List[Dict[str, Any]] = []

    def add(self, rule: str, points: int, label: str, detail: str = "", severity: str = "medium", tag: str = "") -> None:
        self.findings.append({"rule": rule, "label": label, "detail": detail, "points": points, "severity": severity, "tag": tag})


def judge(result: Dict[str, Any]) -> None:
    """Sets score and verdict from the findings that count."""
    findings = result["findings"]
    findings.sort(key=lambda f: (-f["points"], SEVERITIES.index(f["severity"]), f["label"]))
    if result.get("error"):
        result.update(risk_score=None, verdict="NOT JUDGED")
        return
    per_tag: Counter = Counter()
    for f in findings:
        per_tag[f["tag"]] += f["points"]
    score = sum(min(n, CAPS.get(tag, 1000)) for tag, n in per_tag.items())
    # only something known by name is called malicious; everything else is a suspicion
    known = any(f["tag"] == "malware" for f in findings)
    score = max(score, 90) if known else min(score, 79)
    result.update(risk_score=min(100, score), verdict=next(v for limit, v in THRESHOLDS if min(100, score) >= limit))
