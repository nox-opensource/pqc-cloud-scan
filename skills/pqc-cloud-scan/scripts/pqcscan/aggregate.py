"""Cross-cloud totals for the summary."""
from __future__ import annotations

from collections import Counter, OrderedDict
from typing import Dict, List

from . import data
from .model import CATEGORIES, CLOUDS, DIFFICULTIES
from .rules import group_time

ROW_KEYS = CATEGORIES + ("not_checked",)
_DIFF_RANK = {d: i for i, d in enumerate(DIFFICULTIES)}


def _empty_row() -> Dict[str, int]:
    return {"aws": 0, "gcp": 0, "azure": 0, "total": 0}


def groups(findings: list) -> List[dict]:
    """One group per rule: the unit the summary and report talk about."""
    by_rule: "OrderedDict[str, dict]" = OrderedDict()
    for f in findings:
        g = by_rule.get(f.rule_id)
        if g is None:
            g = by_rule[f.rule_id] = {
                "rule_id": f.rule_id, "title": f.title, "category": f.category, "urgency": f.urgency,
                "fix_status": f.fix_status, "difficulty": f.difficulty, "outage_level": f.outage_level,
                "outage_reason": f.outage_reason, "time_hours": f.time_hours, "fix_steps": f.fix_steps_generic or f.fix_steps,
                "docs_url": f.docs_url, "sources": f.sources, "verified": f.verified,
                "count": 0, "clouds": set(), "findings": []}
        g["count"] += 1
        g["clouds"].add(f.cloud)
        g["findings"].append(f)
    out = []
    for g in by_rule.values():
        g["clouds"] = sorted(g["clouds"])
        g["time"] = group_time(g["time_hours"], g["count"])
        out.append(g)
    out.sort(key=lambda g: (g["urgency"] != "urgent", g["urgency"] == "", g["category"], g["rule_id"]))
    return out


def summarize(result, scopes: list) -> dict:
    rows = {k: _empty_row() for k in ROW_KEYS}
    for f in result.findings:
        rows.setdefault(f.category, _empty_row())[f.cloud] += 1
    for a in result.assets:
        if a.crypto and all(u.status in ("safe", "hybrid") for u in a.crypto):
            rows["safe"][a.cloud] += 1
    for c in result.coverage:
        if c.status in ("not_checked", "partial"):
            rows["not_checked"][c.cloud] += 1
    for row in rows.values():
        row["total"] = sum(row[c] for c in CLOUDS)

    flagged = _empty_row()
    flagged_curves = Counter()
    for f in result.findings:
        if f.flag:
            flagged[f.cloud] += 1
            flagged_curves[f.curve] += 1
    flagged["total"] = sum(flagged[c] for c in CLOUDS)
    flags = {f["id"]: f for f in data.load_watchlist().get("flags", [])}

    gs = groups(result.findings)
    fix_counts = Counter(f.fix_status for f in result.findings if f.category != "unknown")
    fixable = [g for g in gs if g["fix_status"] == "fix_available"]
    lo = sum(g["time"][0] for g in fixable)
    hi = sum(g["time"][1] for g in fixable)
    outage = Counter()
    for g in fixable:
        if g["outage_level"]:
            outage[g["outage_level"]] += g["count"]
    start = sorted(fixable, key=lambda g: (g["urgency"] != "urgent",
                                           _DIFF_RANK.get(g["difficulty"], len(DIFFICULTIES)),
                                           -g["count"], g["rule_id"]))[:3]
    scanned: Dict[str, List[str]] = {c: [] for c in CLOUDS}
    for s in scopes:
        scanned.setdefault(s.cloud, []).append(s.id)
    return {
        "rows": rows,
        "fix_status_counts": {k: fix_counts.get(k, 0) for k in
                              ("fix_available", "no_fix_yet", "no_fix_without_replacing", "unconfirmed")},
        "effort_hours": (lo, hi),
        "outage_mix": {k: outage.get(k, 0) for k in ("Low", "Medium", "High")},
        "start_here": [{k: g[k] for k in ("rule_id", "title", "count", "difficulty", "time", "outage_level",
                                          "outage_reason", "urgency")} for g in start],
        "groups": gs,
        "scanned": {c: sorted(v) for c, v in scanned.items()},
        "not_checked": rows["not_checked"]["total"],
        "flagged": flagged,
        # not in the flagged count, but likely on the same curves: say so instead of implying they are clear
        "curve_unread": {"key_exchange": sum(1 for f in result.findings
                                             if f.category == "key_exchange" and f.status == "vulnerable" and not f.curve),
                         "certificates": sum(1 for f in result.findings if f.identifier == "x509")},
        "flagged_curves": dict(sorted(flagged_curves.items())),
        "flags": [flags[i] for i in sorted({f.flag_id for f in result.findings if f.flag_id} & set(flags))]
                 or list(flags.values())[:1],
    }
