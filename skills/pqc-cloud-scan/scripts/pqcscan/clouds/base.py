"""Shared base for cloud adapters."""
from __future__ import annotations

import shutil
from typing import List, Optional

from ..preflight import Identity, Scope


class BaseAdapter:
    name = ""
    cli = ""
    operations: List[tuple] = []
    permissions: List[str] = []

    def available(self) -> bool:
        return shutil.which(self.cli) is not None

    def list_scopes(self, runner) -> List[Scope]:
        return []

    def default_scopes(self, runner) -> List[Scope]:
        return []

    def resolve(self, runner, requested: List[str], regions: List[str]) -> List[Scope]:
        return [Scope(cloud=self.name, id=r, label=r, regions=list(regions)) for r in requested]

    def probe_region(self, scope: Scope) -> Optional[str]:
        """The region the access check probes regional collectors in."""
        return scope.regions[0] if scope.regions else None

    def region_reachable(self, runner, scope: Scope, region: str) -> bool:
        """True when the cloud's API answers in this region (used to tell "service not offered here" from
        a network failure). Adapters that can't tell say False, so the check counts as not checked."""
        return False

    def identity(self, runner, scope: Scope) -> Identity:
        return Identity(principal="unknown", kind="unknown", can_write="unknown")

    def sign_in_hint(self, scope: Scope) -> str:
        return f"Sign in to {self.name} with its CLI ({self.cli})."

    def grant_instructions(self, identity, scope: Scope, missing_permissions: List[str]) -> str:
        return "Grant these read permissions: " + ", ".join(missing_permissions)
