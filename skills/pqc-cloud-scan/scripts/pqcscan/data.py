"""Loads rules/<cloud>.json (algorithm tables and finding rules)."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Dict, Optional

SKILL_DIR = Path(__file__).resolve().parents[2]
RULES_DIR = SKILL_DIR / "rules"

_lock = threading.Lock()
_cache: Dict[str, dict] = {}


def set_rules_dir(path: Optional[Path]) -> None:
    """Tests: point at a different rules directory (None restores the default)."""
    global RULES_DIR
    RULES_DIR = Path(path) if path else SKILL_DIR / "rules"
    clear_cache()


def clear_cache() -> None:
    with _lock:
        _cache.clear()


def load_cloud_file(cloud: str) -> dict:
    with _lock:
        if cloud not in _cache:
            path = RULES_DIR / f"{cloud}.json"
            if path.exists():
                with open(path, encoding="utf-8") as fh:
                    _cache[cloud] = json.load(fh)
            else:
                _cache[cloud] = {"cloud": cloud, "rules_version": "", "algorithms": [], "rules": []}
        return _cache[cloud]


def load_watchlist() -> dict:
    """rules/watchlist.json: curve names for the identifiers the clouds return, and the curves an
    authority has asked organizations to inventory."""
    with _lock:
        if "_watchlist" not in _cache:
            path = RULES_DIR / "watchlist.json"
            _cache["_watchlist"] = (json.loads(path.read_text(encoding="utf-8")) if path.exists()
                                    else {"curves": [], "kind_curves": [], "flags": []})
        return _cache["_watchlist"]


def rules_versions() -> Dict[str, str]:
    return {c: load_cloud_file(c).get("rules_version", "") for c in ("aws", "gcp", "azure")}
