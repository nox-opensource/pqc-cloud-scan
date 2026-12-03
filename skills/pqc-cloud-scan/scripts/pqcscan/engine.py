"""Runs every collector for every scope and region, then classifies and finds."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from . import classify, registry, rules
from .context import ScanContext
from .errors import CallError, NotAllowed
from .model import Asset, Coverage, Finding

POLICY_REASON = "blocked by an organization policy (SCP); no permission grant would change this"
REGION_POLICY_REASON = "region blocked by an organization policy (SCP); nothing here was checked"
NETWORK_REASON = "could not reach the cloud API (network problem); nothing was checked here"
NOT_OFFERED_REASON = "service not offered in this region"

_REASONS = {
    "access_denied": ("not_checked", "access denied"),
    # an organization policy (for example an AWS SCP) is not a missing grant, but nothing was checked
    "blocked_by_policy": ("not_checked", POLICY_REASON),
    "unreachable": ("not_checked", NETWORK_REASON),
    "not_enabled": ("not_applicable", "service not enabled here"),
    "not_signed_in": ("not_checked", "not signed in"),
    "timeout": ("partial", "timeout"),
    "throttled": ("partial", "throttled by the cloud API"),
    "not_found": ("not_checked", "not found"),
    "other": ("not_checked", "error"),
}


@dataclass
class ScanResult:
    assets: List[Asset] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    coverage: List[Coverage] = field(default_factory=list)


def _unreachable(runner, scope, region: str, reach: Dict[tuple, bool]) -> Tuple[str, str]:
    """The service endpoint didn't answer. If the cloud's identity endpoint answers in the same region the
    service just isn't offered there; otherwise it is a network problem and nothing was checked."""
    key = (scope.cloud, scope.id, region)
    if key not in reach:
        check = getattr(registry.adapter(scope.cloud), "region_reachable", None)
        try:
            reach[key] = bool(check(runner, scope, region)) if callable(check) else False
        except Exception:
            reach[key] = False
    return ("not_applicable", NOT_OFFERED_REASON) if reach[key] else ("not_checked", NETWORK_REASON)


def _collapse_policy_regions(coverage: List[Coverage]) -> List[Coverage]:
    """A region where every check is blocked by an organization policy becomes one line, not one per check."""
    by_region: Dict[tuple, List[Coverage]] = {}
    for c in coverage:
        by_region.setdefault((c.cloud, c.scope, c.region), []).append(c)
    out: List[Coverage] = []
    for (cloud, scope, region), rows in by_region.items():
        if region not in ("global", "*") and len(rows) > 1 and all(r.reason == POLICY_REASON for r in rows):
            out.append(Coverage(cloud=cloud, scope=scope, region=region, collector="all checks",
                                status="not_checked", reason=REGION_POLICY_REASON))
        else:
            out.extend(rows)
    return out


def _job(runner, scope, c, region: str, reach: Dict[tuple, bool]) -> Tuple[List[Asset], Coverage]:
    ctx = ScanContext(scope.cloud, scope, runner, c.name)
    cov = Coverage(cloud=scope.cloud, scope=scope.id, region=region, collector=c.name, status="checked")
    try:
        assets = list(c.fn(ctx, region) or [])
    except CallError as e:
        if e.kind == "unreachable":
            status, reason = _unreachable(runner, scope, region, reach)
        else:
            status, reason = _REASONS.get(e.kind, ("not_checked", "error"))
        cov.status = status
        cov.reason = reason if e.kind not in ("other",) else f"error: {e.message[:200]}"
        if e.kind == "access_denied":
            cov.permission_needed = ", ".join(c.permissions)
        return [], cov
    except NotAllowed as e:
        cov.status, cov.reason = "not_checked", f"internal: {e}"
        return [], cov
    except Exception as e:  # a collector bug must not stop the whole scan
        cov.status, cov.reason = "not_checked", f"collector error: {type(e).__name__}: {str(e)[:200]}"
        return [], cov
    if ctx.partial_reasons:
        cov.status = "partial"
        cov.reason = "; ".join(ctx.partial_reasons)
        cov.permission_needed = ", ".join(ctx.partial_permissions)
    return assets, cov


def run_scan(runner, scopes: Iterable, max_workers: int = 8,
             skip: Optional[Set[Tuple[str, str]]] = None, progress=None) -> ScanResult:
    """skip: {(scope_id, collector_name)} to leave out (missing permission the user chose to skip).
    progress(scope, done, total, resources, checks_not_run) is called as each scope finishes collecting."""
    skip = skip or set()
    scopes = list(scopes)
    jobs = []
    coverage: List[Coverage] = []
    for scope in scopes:
        for c in registry.collectors_for(scope.cloud):
            regions = (scope.regions or ["global"]) if c.regional else ["global"]
            if (scope.id, c.name) in skip:
                coverage.append(Coverage(cloud=scope.cloud, scope=scope.id, region="*", collector=c.name,
                                         status="not_checked", reason="skipped: missing permission",
                                         permission_needed=", ".join(c.permissions)))
                continue
            for region in regions:
                jobs.append((scope, c, region))
    assets: List[Asset] = []
    reach: Dict[tuple, bool] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        tally = {}  # per scope: [jobs left, resources, checks not run]
        for scope, _, _ in jobs:
            tally.setdefault(id(scope), [0, 0, 0])[0] += 1
        finished = 0
        for (scope, _, _), (found, cov) in zip(jobs, ex.map(lambda j: _job(runner, *j, reach), jobs)):
            assets.extend(found)
            coverage.append(cov)
            t = tally[id(scope)]
            t[0] -= 1
            t[1] += len(found)
            t[2] += cov.status in ("not_checked", "partial")
            if t[0] == 0 and progress is not None:
                finished += 1
                progress(scope, finished, len(tally), t[1], t[2])
    coverage = _collapse_policy_regions(coverage)
    for a in assets:
        classify.classify_asset(a)
    assets.sort(key=lambda a: a.sort_key())
    coverage.sort(key=lambda c: c.sort_key())
    return ScanResult(assets=assets, findings=rules.evaluate(assets), coverage=coverage)
