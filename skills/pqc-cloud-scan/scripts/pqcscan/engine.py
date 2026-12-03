"""Runs every collector for every scope and region, then classifies and finds."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Set, Tuple

from . import classify, registry, rules
from .context import ScanContext
from .errors import CallError, NotAllowed
from .model import Asset, Coverage, Finding

_REASONS = {
    "access_denied": ("not_checked", "access denied"),
    # an organization policy (for example an AWS SCP that denies a region) is not a missing grant
    "blocked_by_policy": ("not_applicable", "blocked by an organization policy (SCP)"),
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


def _job(runner, scope, c, region: str) -> Tuple[List[Asset], Coverage]:
    ctx = ScanContext(scope.cloud, scope, runner, c.name)
    cov = Coverage(cloud=scope.cloud, scope=scope.id, region=region, collector=c.name, status="checked")
    try:
        assets = list(c.fn(ctx, region) or [])
    except CallError as e:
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
             skip: Optional[Set[Tuple[str, str]]] = None) -> ScanResult:
    """skip: {(scope_id, collector_name)} to leave out (missing permission the user chose to skip)."""
    skip = skip or set()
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
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        for found, cov in ex.map(lambda j: _job(runner, *j), jobs):
            assets.extend(found)
            coverage.append(cov)
    for a in assets:
        classify.classify_asset(a)
    assets.sort(key=lambda a: a.sort_key())
    coverage.sort(key=lambda c: c.sort_key())
    return ScanResult(assets=assets, findings=rules.evaluate(assets), coverage=coverage)
