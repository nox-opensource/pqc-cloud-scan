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


def classify_asset(asset) -> None:
    for use in asset.crypto:
        classify_use(asset.cloud, use)
