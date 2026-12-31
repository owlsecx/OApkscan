"""Secrets and addresses in the texts of an app, the same for Android and iOS."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List
from urllib.parse import urlsplit

from .common import DYNAMIC_HOSTS, NAMESPACE_HOSTS, SECRET_PATTERNS
from .risk import RiskScore

_SECRETS = [(re.compile(rx), label, sev) for rx, label, sev in SECRET_PATTERNS]
_URL = re.compile(r"(?i)\bhttps?://[^\s'\"<>\\^`{}|]{4,2000}")
_SECRET_POINTS = {"critical": 12, "high": 6, "medium": 2, "info": 0}


def _public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def scan_texts(texts: Iterable[str]) -> Dict[str, List[Any]]:
    """Every text by itself, so that two neighbours do not make one key."""
    secrets, seen, urls = [], set(), {}
    for text in texts:
        for rx, label, sev in _SECRETS:
            for m in rx.finditer(text):
                if (label, m.group(0)) not in seen:
                    seen.add((label, m.group(0)))
                    secrets.append({"label": label, "value": m.group(0)[:300], "severity": sev})
        for m in _URL.finditer(text):
            url = m.group(0).rstrip(".,;)")
            host = _host(url)
            if host and "." in host and host not in NAMESPACE_HOSTS:
                urls[url] = host
    hosts = dict.fromkeys(urls.values())
    return {"secrets": secrets, "urls": list(urls), "ips": [h for h in hosts if _public(h)],
            "dynamic": [h for h in hosts if h.endswith(DYNAMIC_HOSTS)], "onion": [h for h in hosts if h.endswith(".onion")]}


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def score_texts(found: Dict[str, List[Any]], rs: RiskScore) -> None:
    for s in found["secrets"]:
        rs.add("secret", _SECRET_POINTS[s["severity"]], f"Secret: {s['label']}", s["value"], s["severity"], "secret")
    for key, rule, points, label, sev in (("ips", "ip-address", 8, "Server addressed by its number", "medium"),
                                          ("dynamic", "dynamic-host", 15, "Server behind a dynamic name or tunnel", "high"),
                                          ("onion", "onion-host", 20, "Server in the Tor network", "high")):
        if found[key]:
            rs.add(rule, points, label, ", ".join(found[key][:10]) + (f" and {len(found[key]) - 10} more" if len(found[key]) > 10 else ""), sev, "address")
