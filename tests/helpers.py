"""Test helpers: a fake runner that enforces the same allowlist as the real one."""
from __future__ import annotations

import copy
import json
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

from pqcscan import classify, data, registry
from pqcscan.errors import CallError, NotAllowed
from pqcscan.preflight import Identity, Scope
from pqcscan.runner import check_allowed

SCOPE_FLAGS = ("--profile", "--region", "--project", "--subscription")
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def strip_scope_flags(argv: List[str]) -> List[str]:
    out, skip = [], False
    for tok in argv:
        if skip:
            skip = False
            continue
        if tok in SCOPE_FLAGS:
            skip = True
            continue
        out.append(tok)
    return out


class FakeRunner:
    """responses / errors are keyed by "<cloud> <argv...>". A key is tried first with the
    exact argv, then with the scope flags (--profile/--region/--project/--subscription) removed.
    errors values are (kind, message). Unknown calls raise CallError("other", "no fixture")."""

    def __init__(self, responses: Dict[str, object] = None, errors: Dict[str, Tuple[str, str]] = None):
        self.responses = responses or {}
        self.errors = errors or {}
        self.calls: List[str] = []

    def run(self, cloud: str, argv: List[str]) -> object:
        check_allowed(cloud, argv)  # raises NotAllowed exactly like Runner
        exact = f"{cloud} " + " ".join(argv)
        stripped = f"{cloud} " + " ".join(strip_scope_flags(argv))
        self.calls.append(exact)
        for key in (exact, stripped):
            if key in self.errors:
                kind, msg = self.errors[key]
                raise CallError(kind, msg)
            if key in self.responses:
                return copy.deepcopy(self.responses[key])
        raise CallError("other", f"no fixture for: {stripped}")


def load_fixture(cloud: str, name: str):
    with open(FIXTURES / cloud / name, encoding="utf-8") as fh:
        return json.load(fh)


class TempRules:
    """Context manager: write rules/<cloud>.json files into a temp dir and point the loader there."""

    def __init__(self, files: Dict[str, dict]):
        self.files = files
        self.tmp = None

    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        for cloud, content in self.files.items():
            Path(self.tmp.name, f"{cloud}.json").write_text(json.dumps(content), encoding="utf-8")
        data.set_rules_dir(Path(self.tmp.name))
        classify.reset()
        return self

    def __exit__(self, *exc):
        data.set_rules_dir(None)
        classify.reset()
        self.tmp.cleanup()


class FakeAdapter:
    """Minimal adapter for core tests."""

    def __init__(self, name="aws", can_write="no", ops=None, scopes=None, identity_error=None, available=True):
        self.name = name
        self.cli = name
        self.operations = ops or []
        self.permissions = ["test:Identity"]
        self._can_write = can_write
        self._scopes = scopes or [Scope(cloud=name, id="123", label="test scope", regions=["r1"])]
        self._identity_error = identity_error  # (kind, message) raised by identity()
        self._available = available

    def available(self):
        return self._available

    def list_scopes(self, runner):
        return list(self._scopes)

    def default_scopes(self, runner):
        return list(self._scopes)

    def resolve(self, runner, requested, regions):
        return [Scope(cloud=self.name, id=r, label=r, regions=list(regions) or ["r1"]) for r in requested]

    def identity(self, runner, scope):
        if self._identity_error:
            raise CallError(*self._identity_error)
        return Identity(principal="tester", kind="user", can_write=self._can_write,
                        write_reason="admin" if self._can_write == "yes" else "")

    def sign_in_hint(self, scope):
        return "run the login command"

    def grant_instructions(self, identity, scope, missing_permissions):
        return "grant " + " ".join(missing_permissions)
