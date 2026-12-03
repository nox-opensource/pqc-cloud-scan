"""Turns vulnerable and unknown crypto uses into findings with fix guidance.

Verification policy: a rule's fix status other than `unconfirmed` needs an official
source; without one it is reported as `unconfirmed`."""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from . import data
from .model import Finding, urgency_for

FALLBACK_CATEGORY = {"key_exchange": "key_exchange", "encryption": "data_keys", "signature": "signing_keys",
                     "mac": "unknown", "hash": "unknown"}
FALLBACK_TITLE = {
    "key_exchange": "Classical key exchange (no specific rule yet)",
    "encryption": "Data encrypted or wrapped with a quantum-vulnerable key (no specific rule yet)",
    "signature": "Quantum-vulnerable signatures (no specific rule yet)",
}


def load_rules(cloud: str) -> List[dict]:
    return list(data.load_cloud_file(cloud).get("rules", []))


def _matches(rule: dict, asset, use) -> bool:
    if rule.get("resource_type") != asset.resource_type:
        return False
    if rule.get("function") and rule["function"] != use.function:
        return False
    if use.status not in rule.get("status", ["vulnerable"]):
        return False
    for k, v in (rule.get("attributes") or {}).items():
        if asset.attributes.get(k) != v:
            return False
    return True


def find_rule(asset, use) -> Optional[dict]:
    for rule in load_rules(asset.cloud):
        if _matches(rule, asset, use):
            return rule
    return None


_ATTR = re.compile(r"\{attr:([A-Za-z0-9_]+)\}")


def fill(template: str, asset) -> str:
    """Placeholders: {native_id} {name} {region} {scope}, and {attr:<key>} for any asset attribute."""
    out = template or ""
    for key, value in (("native_id", asset.native_id), ("name", asset.name),
                       ("region", asset.region), ("scope", asset.scope)):
        out = out.replace("{" + key + "}", value or "")
    return _ATTR.sub(lambda m: str(asset.attributes.get(m.group(1), "")), out)


_PLACEHOLDER = re.compile(r"\{(?:attr:)?([A-Za-z0-9_]+)\}")
_SCOPE_WORD = {"aws": "account", "gcp": "project", "azure": "subscription"}


def generic(template: str, cloud: str) -> str:
    """The template with <placeholders> in place of one resource's values: {attr:key_ring} -> <key ring>."""
    def name(m):
        key = m.group(1)
        key = {"native_id": "id", "scope": _SCOPE_WORD.get(cloud, "scope")}.get(key, key)
        return "<" + key.replace("_", " ") + ">"
    return _PLACEHOLDER.sub(name, template or "")


def group_time(rule_time: dict, n: int) -> Tuple[float, float]:
    base = (rule_time or {}).get("base", [0, 0])
    per = (rule_time or {}).get("per_item", [0, 0])
    return (float(base[0]) + float(per[0]) * n, float(base[1]) + float(per[1]) * n)


def flag_for(use) -> Optional[dict]:
    """The watchlist flag for a vulnerable use on a flagged curve (hybrid and safe uses are not flagged)."""
    if use.status != "vulnerable" or not use.curve:
        return None
    for flag in data.load_watchlist().get("flags", []):
        if use.curve in flag.get("curves", []):
            return flag
    return None


def _finding(asset, use, rule: Optional[dict]) -> Finding:
    if rule is None:
        category = "unknown" if use.status == "unknown" else FALLBACK_CATEGORY.get(use.function, "unknown")
        title = ("Post-quantum status unknown" if use.status == "unknown"
                 else FALLBACK_TITLE.get(use.function, "Quantum-vulnerable cryptography (no specific rule yet)"))
        rule = {"id": f"generic-{use.function}" if use.status != "unknown" else "generic-unknown",
                "title": title, "category": category, "fix_status": "unconfirmed",
                "fix": {"steps": [], "command": "", "docs_url": ""}, "difficulty": "",
                "time_hours": {"base": [0, 0], "per_item": [0, 0]},
                "outage": {"level": "", "reason": ""}, "sources": []}
    sources = list(rule.get("sources") or [])
    verified = bool(sources)
    fix_status = rule.get("fix_status", "unconfirmed")
    if fix_status != "unconfirmed" and not verified:
        fix_status = "unconfirmed"
    fix = rule.get("fix") or {}
    category = rule.get("category", "unknown")
    return Finding(
        rule_id=rule["id"], title=rule.get("title", rule["id"]), cloud=asset.cloud, scope=asset.scope,
        region=asset.region, service=asset.service, resource_type=asset.resource_type,
        category=category, urgency=urgency_for(category), fix_status=fix_status,
        fix_steps=[fill(s, asset) for s in fix.get("steps", [])],
        fix_command=fill(fix.get("command", ""), asset), docs_url=fix.get("docs_url", ""),
        difficulty=rule.get("difficulty", ""), time_hours=rule.get("time_hours") or {"base": [0, 0], "per_item": [0, 0]},
        outage_level=(rule.get("outage") or {}).get("level", ""),
        outage_reason=(rule.get("outage") or {}).get("reason", ""),
        verified=verified, sources=sources, asset_id=asset.asset_id, asset_name=asset.name,
        native_id=asset.native_id, console_url=asset.console_url, identifier=use.identifier,
        function=use.function, status=use.status, used_by=sorted(asset.used_by),
        fix_steps_generic=[generic(s, asset.cloud) for s in fix.get("steps", [])],
        curve=use.curve, flag=(flag_for(use) or {}).get("label", ""), flag_id=(flag_for(use) or {}).get("id", ""))


def evaluate(assets: list) -> List[Finding]:
    findings = []
    for asset in assets:
        for use in asset.crypto:
            if use.status not in ("vulnerable", "unknown"):
                continue
            findings.append(_finding(asset, use, find_rule(asset, use)))
    findings.sort(key=lambda f: f.sort_key())
    return findings
