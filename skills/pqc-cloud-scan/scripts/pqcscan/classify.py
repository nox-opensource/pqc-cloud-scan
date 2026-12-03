"""Maps each crypto use's raw identifier to a family, parameter and quantum status.

Verification policy: an entry may only say `hybrid` or `safe` when it cites an
official source; otherwise the result is `unknown`. Anything not in the table is
`unknown`, never `safe`."""
from __future__ import annotations

import re
from typing import List

from . import data

POSITIVE = ("hybrid", "safe")


def load_tables(cloud: str) -> List[dict]:
    entries = []
    for e in data.load_cloud_file(cloud).get("algorithms", []):
        entry = dict(e)
        entry["_re"] = re.compile(e["pattern"])
        entries.append(entry)
    return entries


_compiled = {}


def _tables(cloud: str) -> List[dict]:
    key = (str(data.RULES_DIR), cloud)
    if key not in _compiled:
        _compiled[key] = load_tables(cloud)
    return _compiled[key]


def reset() -> None:
    _compiled.clear()
    _curve_res.clear()


def classify_use(cloud: str, use) -> None:
    for entry in _tables(cloud):
        if entry.get("kind") != use.kind:
            continue
        m = entry["_re"].search(use.identifier or "")
        if not m:
            continue
        use.family = entry.get("family", "")
        use.parameter = m.group(1) if m.groups() and m.group(1) else ""
        status = entry.get("status", "unknown")
        if status in POSITIVE and not entry.get("sources"):
            status = "unknown"
        use.status = status
        return
    use.family = use.family or ""
    use.status = "unknown"


_curve_res = {}


def curve_of(use) -> str:
    """The elliptic curve an identifier names, normalized ("P-256", "Curve25519", ...), or "".
    RSA identifiers never name a curve (their hash names, such as SHA256, must not match)."""
    wl = data.load_watchlist()
    key = str(data.RULES_DIR)
    if key not in _curve_res:
        _curve_res[key] = ([(c["curve"], re.compile(c["pattern"])) for c in wl.get("curves", [])],
                           [(c["kind"], c["curve"], re.compile(c["pattern"])) for c in wl.get("kind_curves", [])])
    general, by_kind = _curve_res[key]
    ident = use.identifier or ""
    for kind, curve, rx in by_kind:
        if kind == use.kind and rx.search(ident):
            return curve
    if (use.family or "").upper().startswith("RSA") or ident.upper().startswith("RSA"):
        return ""
    for curve, rx in general:
        if rx.search(ident):
            return curve
    return ""


def classify_asset(asset) -> None:
    for use in asset.crypto:
        classify_use(asset.cloud, use)
        use.curve = curve_of(use)
