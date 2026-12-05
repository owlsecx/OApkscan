from .common import *  # noqa: F401,F403
from .ui import C, c
from .util import _truncate




# ═══════════════════════════════════════════════════════════════════════════
#   RISK SCORE ENGINE
# ═══════════════════════════════════════════════════════════════════════════

class RiskScore:
    THRESHOLDS = [(80, "MALICIOUS"), (60, "HIGH RISK"), (35, "SUSPICIOUS"),
                  (15, "LOW RISK"),  (0,  "CLEAN")]
    VERDICT_COLORS = {
        "MALICIOUS":  C.RED + C.BOLD,
        "HIGH RISK":  C.RED,
        "SUSPICIOUS": C.ORANGE,
        "LOW RISK":   C.YELLOW,
        "CLEAN":      C.GREEN + C.BOLD,
    }
    SEV_COLORS = {
        "critical": C.RED + C.BOLD,
        "high":     C.RED,
        "medium":   C.YELLOW,
        "low":      C.GREEN,
        "info":     C.CYAN,
    }
    SEV_PTS = {"critical": 35, "high": 20, "medium": 10, "low": 5, "info": 2}

    def __init__(self):
        self._raw      : int  = 0
        self._findings : List[Dict] = []
        self._tags     : set  = set()

    def add(self, pts: int, label: str, detail: str = "", sev: str = "medium",
            tag: str = ""):
        self._raw += pts
        entry = {"label": label, "detail": detail, "points": pts, "severity": sev}
        if tag:
            entry["tag"] = tag
            self._tags.add(tag)
        self._findings.append(entry)

    def tag(self, name: str) -> bool:
        return name in self._tags

    @property
    def score(self) -> int:
        return min(100, max(0, self._raw))

    @property
    def verdict(self) -> str:
        s = self.score
        for threshold, label in self.THRESHOLDS:
            if s >= threshold:
                return label
        return "CLEAN"

    @property
    def verdict_color(self) -> str:
        return self.VERDICT_COLORS.get(self.verdict, C.WHITE)

    @property
    def findings(self) -> List[Dict]:
        return sorted(self._findings, key=lambda x: x["points"], reverse=True)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self._findings if f["severity"] == "critical" and f["points"] > 0)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self._findings if f["severity"] == "high" and f["points"] > 0)

    def print_report(self):
        score  = self.score
        filled = int(score / 5)
        bar    = "█" * filled + "░" * (20 - filled)
        print()
        print(c("─" * 72, C.CYAN))
        print(f"  {c('Risk Score :', C.CYAN)}  {c(bar, self.verdict_color)}  "
              f"{c(str(score) + '/100', C.BOLD + C.WHITE)}")
        print(f"  {c('Verdict    :', C.CYAN)}  "
              f"{c(self.verdict, self.verdict_color)}   "
              f"{c(f'({self.critical_count} critical · {self.high_count} high findings)', C.DIM)}")
        print(c("─" * 72, C.CYAN))
        print()
        for f in self.findings:
            if f["points"] <= 0:
                continue
            clr     = self.SEV_COLORS.get(f["severity"], C.WHITE)
            pts_str = f"+{f['points']:>3}"
            detail  = f"  {c(_truncate(f['detail'], 48), C.DIM)}" if f["detail"] else ""
            label   = _truncate(f["label"], 44)
            print(f"  {c(pts_str, clr)}  {c(label, C.WHITE):<52}{detail}")
