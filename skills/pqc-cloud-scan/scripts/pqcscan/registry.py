"""Registry of collectors and cloud adapters: the single source of truth for
which read operations the scanner may call and which permissions it needs."""
from __future__ import annotations

import contextlib
import importlib
from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List, Optional, Set, Tuple


@dataclass
class Collector:
    cloud: str
    name: str
    service: str
    regional: bool
    operations: List[Tuple[str, ...]]
    permissions: List[str]
    probe: List[str]
    fn: Callable


_COLLECTORS: Dict[str, Dict[str, Collector]] = {}
_ADAPTERS: Dict[str, object] = {}


def collector(*, cloud: str, name: str, service: str, regional: bool,
              operations: List[Tuple[str, ...]], permissions: List[str], probe: List[str]) -> Callable:
    """Decorator that registers a collector function fn(ctx, region) -> list[Asset]."""

    def deco(fn: Callable) -> Callable:
        _COLLECTORS.setdefault(cloud, {})[name] = Collector(
            cloud=cloud, name=name, service=service, regional=regional,
            operations=[tuple(op) for op in operations], permissions=list(permissions),
            probe=list(probe), fn=fn)
        return fn

    return deco


def register_adapter(adapter) -> None:
    _ADAPTERS[adapter.name] = adapter


def adapter(cloud: str):
    return _ADAPTERS.get(cloud)


def adapters() -> list:
    return [_ADAPTERS[k] for k in sorted(_ADAPTERS)]


def collectors_for(cloud: str) -> List[Collector]:
    return [c for _, c in sorted(_COLLECTORS.get(cloud, {}).items())]


def leading_tokens(argv: List[str]) -> Tuple[str, ...]:
    out = []
    for tok in argv:
        if tok.startswith("-"):
            break
        out.append(tok)
    return tuple(out)


def operation_key(cloud: str, argv: List[str]) -> Tuple[str, ...]:
    if cloud == "aws":
        return tuple(argv[:2])
    return leading_tokens(argv)


def allowed_operations(cloud: str) -> Set[Tuple[str, ...]]:
    ops: Set[Tuple[str, ...]] = set()
    for c in collectors_for(cloud):
        ops.update(c.operations)
    ad = adapter(cloud)
    if ad is not None:
        ops.update(tuple(op) for op in getattr(ad, "operations", []))
    return ops


def is_allowed(cloud: str, argv: List[str]) -> bool:
    """aws: (service, operation) must be declared exactly.
    gcloud/az: a declared command must be a prefix of the leading words, followed by
    at most one positional argument (for example a project ID)."""
    ops = allowed_operations(cloud)
    if cloud == "aws":
        return operation_key(cloud, argv) in ops
    key = leading_tokens(argv)
    for op in ops:
        if key[:len(op)] == op and len(key) - len(op) <= 1:
            return True
    return False


def load_clouds() -> None:
    for name in ("aws", "gcp", "azure"):
        importlib.import_module(f"pqcscan.clouds.{name}")


@contextlib.contextmanager
def isolated() -> Iterator[None]:
    """Tests: snapshot the registry and restore it afterwards."""
    saved_c = {k: dict(v) for k, v in _COLLECTORS.items()}
    saved_a = dict(_ADAPTERS)
    try:
        yield
    finally:
        _COLLECTORS.clear()
        _COLLECTORS.update(saved_c)
        _ADAPTERS.clear()
        _ADAPTERS.update(saved_a)


def clear(cloud: Optional[str] = None) -> None:
    """Tests: remove collectors (and the adapter) for one cloud or all clouds."""
    if cloud is None:
        _COLLECTORS.clear()
        _ADAPTERS.clear()
    else:
        _COLLECTORS.pop(cloud, None)
        _ADAPTERS.pop(cloud, None)
