"""Data model shared by collectors, rules, aggregation and rendering."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Dict, List

CLOUDS = ("aws", "gcp", "azure")
CLOUD_LABELS = {"aws": "AWS", "gcp": "GCP", "azure": "Azure"}
STATUSES = ("vulnerable", "hybrid", "safe", "unknown")
FUNCTIONS = ("key_exchange", "encryption", "signature", "mac", "hash")
FIX_STATUSES = ("fix_available", "no_fix_yet", "no_fix_without_replacing", "unconfirmed")
CATEGORIES = ("key_exchange", "data_keys", "certificates", "signing_keys", "unknown", "safe")
URGENT_CATEGORIES = ("key_exchange", "data_keys")
LATER_CATEGORIES = ("certificates", "signing_keys")
DIFFICULTIES = ("Easy", "Medium", "Hard")
OUTAGE_LEVELS = ("Low", "Medium", "High")


def urgency_for(category: str) -> str:
    if category in URGENT_CATEGORIES:
        return "urgent"
    if category in LATER_CATEGORIES:
        return "later"
    return ""


@dataclass
class CryptoUse:
    function: str
    kind: str
    identifier: str
    evidence: str
    family: str = ""
    parameter: str = ""
    status: str = ""
    curve: str = ""  # normalized elliptic-curve name when the identifier shows one, e.g. "P-256"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Asset:
    cloud: str
    scope: str
    region: str
    service: str
    resource_type: str
    name: str
    native_id: str
    console_url: str = ""
    crypto: List[CryptoUse] = field(default_factory=list)
    used_by: List[str] = field(default_factory=list)
    attributes: Dict[str, str] = field(default_factory=dict)

    @property
    def asset_id(self) -> str:
        raw = "|".join((self.cloud, self.scope, self.resource_type, self.native_id))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def sort_key(self) -> tuple:
        return (self.cloud, self.scope, self.region, self.resource_type, self.native_id)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["asset_id"] = self.asset_id
        d["used_by"] = sorted(self.used_by)
        return d


@dataclass
class Coverage:
    cloud: str
    scope: str
    region: str
    collector: str
    status: str  # checked | not_checked | partial | not_applicable
    reason: str = ""
    permission_needed: str = ""

    def sort_key(self) -> tuple:
        return (self.cloud, self.scope, self.collector, self.region)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    rule_id: str
    title: str
    cloud: str
    scope: str
    region: str
    service: str
    resource_type: str
    category: str
    urgency: str
    fix_status: str
    fix_steps: List[str]
    fix_command: str
    docs_url: str
    difficulty: str
    time_hours: Dict[str, List[float]]
    outage_level: str
    outage_reason: str
    verified: bool
    sources: List[dict]
    asset_id: str
    asset_name: str
    native_id: str
    console_url: str
    identifier: str
    function: str
    status: str
    used_by: List[str] = field(default_factory=list)
    # the steps with <placeholders> instead of this resource's names, for the group heading in reports
    fix_steps_generic: List[str] = field(default_factory=list)
    curve: str = ""
    flag: str = ""        # short label when an authority asked to inventory this, e.g. "NSA: inventory now"
    flag_id: str = ""

    def sort_key(self) -> tuple:
        return (self.cloud, self.scope, self.region, self.resource_type, self.native_id, self.rule_id,
                self.function, self.identifier)

    def to_dict(self) -> dict:
        return asdict(self)
