"""The access check that runs before anything is scanned."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import List, Optional

from . import registry
from .context import ScanContext
from .errors import CallError, NotAllowed


@dataclass
class Scope:
    cloud: str
    id: str
    label: str
    profile: Optional[str] = None
    regions: List[str] = field(default_factory=list)
    status: str = ""  # "" when reachable; set by `list` for a scope it can see but can't use (e.g. sign-in expired)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Identity:
    principal: str
    kind: str
    can_write: str  # yes | no | unknown
    write_reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScopeCheck:
    scope: Scope
    signed_in: bool
    sign_in_hint: str = ""
    identity: Optional[Identity] = None
    missing: List[dict] = field(default_factory=list)       # {"collector", "permissions"}
    not_applicable: List[str] = field(default_factory=list)  # collector names
    blocked_by_policy: List[str] = field(default_factory=list)  # the not_applicable ones an org policy blocks
    errors: List[dict] = field(default_factory=list)         # {"collector", "kind", "message"}
    grant: str = ""
    probe_region: str = ""

    @property
    def missing_permissions(self) -> List[str]:
        perms: List[str] = []
        for m in self.missing:
            for p in m["permissions"]:
                if p not in perms:
                    perms.append(p)
        return perms

    def to_dict(self) -> dict:
        return {
            "scope": self.scope.to_dict(), "signed_in": self.signed_in, "sign_in_hint": self.sign_in_hint,
            "identity": self.identity.to_dict() if self.identity else None, "missing": self.missing,
            "not_applicable": self.not_applicable, "blocked_by_policy": self.blocked_by_policy,
            "errors": self.errors, "grant": self.grant, "probe_region": self.probe_region,
        }

    @property
    def identity_error(self) -> Optional[dict]:
        return next((e for e in self.errors if e.get("collector") == "identity"), None)


def probe_region(ad, scope: Scope) -> Optional[str]:
    """The region regional probes run in: the adapter's choice (AWS avoids regions that organization
    policies commonly deny), else the scope's first region."""
    pick = getattr(ad, "probe_region", None)
    if callable(pick):
        return pick(scope)
    return scope.regions[0] if scope.regions else None


def _probe(runner, scope: Scope, c, region: Optional[str]) -> tuple:
    ctx = ScanContext(scope.cloud, scope, runner, c.name)
    region = region if c.regional else None
    try:
        ctx.call(c.probe, region)
        return (c, None)
    except CallError as e:
        return (c, e)
    except NotAllowed as e:
        return (c, CallError("other", f"probe not allowed: {e}"))


def check_scope(runner, scope: Scope, max_workers: int = 8) -> ScopeCheck:
    ad = registry.adapter(scope.cloud)
    check = ScopeCheck(scope=scope, signed_in=True)
    try:
        check.identity = ad.identity(runner, scope)
    except CallError as e:
        # Any failure here means the identity can't be used, but only a sign-in problem gets the
        # sign-in hint; other errors are shown as they are.
        check.signed_in = False
        if e.kind == "not_signed_in":
            check.sign_in_hint = ad.sign_in_hint(scope)
        check.errors.append({"collector": "identity", "kind": e.kind, "message": e.message[:500]})
        return check
    collectors = registry.collectors_for(scope.cloud)
    region = probe_region(ad, scope)
    check.probe_region = region or ""
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        results = list(ex.map(lambda c: _probe(runner, scope, c, region), collectors))
    for c, err in results:
        if err is None:
            continue
        if err.kind == "access_denied":
            check.missing.append({"collector": c.name, "permissions": list(c.permissions)})
        elif err.kind == "not_enabled":
            check.not_applicable.append(c.name)
        elif err.kind == "blocked_by_policy":  # an organization policy: no grant would help
            check.not_applicable.append(c.name)
            check.blocked_by_policy.append(c.name)
        elif err.kind == "not_signed_in":
            check.signed_in = False
            check.sign_in_hint = ad.sign_in_hint(scope)
        else:
            check.errors.append({"collector": c.name, "kind": err.kind, "message": err.message[:500]})
    if check.missing:
        check.grant = ad.grant_instructions(check.identity, scope, check.missing_permissions)
    return check


def run_preflight(runner, scopes: List[Scope], max_workers: int = 8) -> List[ScopeCheck]:
    return [check_scope(runner, s, max_workers) for s in scopes]
