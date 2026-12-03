"""What a collector gets: one scope, a runner, and a way to report partial reads."""
from __future__ import annotations

from typing import List, Optional


class ScanContext:
    def __init__(self, cloud: str, scope, runner, collector: str = ""):
        self.cloud = cloud
        self.scope = scope
        self.runner = runner
        self.collector = collector
        self.partial_reasons: List[str] = []
        self.partial_permissions: List[str] = []

    def call(self, argv: List[str], region: Optional[str] = None, scoped: bool = True) -> object:
        """Run a read call with this scope's flags appended:
        aws: --profile <p> and --region <region, or us-east-1 for global>;
        gcp: --project <id>; azure: --subscription <id>.
        Pass scoped=False for calls that take no scope flag (for example `az rest`)."""
        args = list(argv)
        if scoped:
            if self.cloud == "aws":
                if self.scope.profile:
                    args += ["--profile", self.scope.profile]
                args += ["--region", region if region and region != "global" else "us-east-1"]
            elif self.cloud == "gcp":
                args += ["--project", self.scope.id]
            elif self.cloud == "azure":
                args += ["--subscription", self.scope.id]
        return self.runner.run(self.cloud, args)

    def partial(self, reason: str, permission_needed: str = "") -> None:
        """Record that part of this collector's resources could not be read
        (for example one KMS key whose key policy denies DescribeKey)."""
        if reason and reason not in self.partial_reasons:
            self.partial_reasons.append(reason)
        if permission_needed and permission_needed not in self.partial_permissions:
            self.partial_permissions.append(permission_needed)
