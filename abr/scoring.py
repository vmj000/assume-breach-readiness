"""Maturity scoring per domain, and the 30/60/90-day remediation plan.

Level 0 Exposed              a red flag failed, or under 40% of weighted controls pass
Level 1 Basic                a critical control failed, or under 70% pass
Level 2 Hardened             70% or more pass, no critical failure
Level 3 Assume-breach ready  90% or more pass, no critical or high failure

Weights: critical 10, high 5, medium 3, low 1, info 0. A PASS is weighted by the check's default
severity, a FAIL by its own severity. UNKNOWN, MANUAL and N/A are excluded from the score; UNKNOWN
lowers coverage instead, which is shown next to every score.
"""
import math
from collections import OrderedDict
from typing import Any, Dict, List, Optional

from .checks.base import DOMAINS, FAIL, PASS, REGISTRY, UNKNOWN, Finding

LEVELS = {0: "Exposed", 1: "Basic", 2: "Hardened", 3: "Assume-breach ready"}
WEIGHT = {"critical": 10, "high": 5, "medium": 3, "low": 1, "info": 0}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _default_severity(check_id: str) -> str:
    for spec in REGISTRY:
        if spec.id == check_id:
            return spec.severity
    return "low"


def score_domain(findings: List[Finding]) -> Dict[str, Any]:
    obs = [f for f in findings if f.status in (PASS, FAIL)]
    unknown = [f for f in findings if f.status == UNKNOWN]
    fails = [f for f in obs if f.status == FAIL]
    total_w = sum(WEIGHT[f.severity if f.status == FAIL else _default_severity(f.check_id)] for f in obs)
    pass_w = sum(WEIGHT[_default_severity(f.check_id)] for f in obs if f.status == PASS)
    pct: Optional[float] = (pass_w / total_w) if total_w else (1.0 if obs else None)
    red = [f for f in fails if f.auto_critical]
    crit = [f for f in fails if f.severity == "critical"]
    high = [f for f in fails if f.severity == "high"]

    if pct is None:
        level = None
    elif red or pct < 0.4:
        level = 0
    elif crit or pct < 0.7:
        level = 1
    elif pct >= 0.9 and not high:
        level = 3
    else:
        level = 2

    counts = {s: sum(1 for f in findings if f.status == s) for s in (PASS, FAIL, UNKNOWN, "MANUAL", "N/A")}
    seen = len(obs) + len(unknown)
    return {
        "level": level,
        "label": LEVELS.get(level, "Not assessed") if level is not None else "Not assessed",
        "weightedPass": None if pct is None else round(pct * 100),
        "coverage": round(100 * len(obs) / seen) if seen else 100,
        "redFlags": len(red),
        "counts": counts,
        "failsBySeverity": {s: sum(1 for f in fails if f.severity == s) for s in SEV_ORDER},
    }


def score(findings: List[Finding]) -> Dict[str, Any]:
    domains = OrderedDict()
    for d, name in DOMAINS.items():
        domains[d] = dict(name=name, **score_domain([f for f in findings if f.domain == d]))
    levels = [v["level"] for v in domains.values() if v["level"] is not None]
    red = sum(v["redFlags"] for v in domains.values())
    overall = math.floor(sum(levels) / len(levels)) if levels else None
    if overall is not None and red:
        overall = min(overall, 1)
    fails = [f for f in findings if f.status == FAIL]
    return {
        "overall": {"level": overall, "label": LEVELS.get(overall, "Not assessed"), "redFlags": red,
                    "fails": len(fails),
                    "failsBySeverity": {s: sum(1 for f in fails if f.severity == s) for s in SEV_ORDER}},
        "domains": domains,
    }


def remediation_plan(findings: List[Finding]) -> Dict[str, List[Dict[str, Any]]]:
    """Group failures by check; red flags and critical in 30 days, high in 60, the rest in 90."""
    by_check: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    for f in findings:
        if f.status != FAIL:
            continue
        item = by_check.setdefault(f.check_id, {"checkId": f.check_id, "domain": f.domain, "title": f.title,
                                                "fix": f.fix, "severity": f.severity, "redFlag": False,
                                                "scopes": []})
        item["scopes"].append(f.scope)
        item["redFlag"] = item["redFlag"] or f.auto_critical
        if SEV_ORDER.index(f.severity) < SEV_ORDER.index(item["severity"]):
            item["severity"] = f.severity
    plan = {"30": [], "60": [], "90": []}
    for item in by_check.values():
        horizon = "30" if item["redFlag"] or item["severity"] == "critical" else \
            "60" if item["severity"] == "high" else "90"
        plan[horizon].append(item)
    for items in plan.values():
        items.sort(key=lambda i: (not i["redFlag"], SEV_ORDER.index(i["severity"]), i["checkId"]))
    return plan
