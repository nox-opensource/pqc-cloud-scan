"""Errors raised by the runner and handled by preflight and the engine."""
from __future__ import annotations

CALL_ERROR_KINDS = ("access_denied", "blocked_by_policy", "not_enabled", "not_signed_in", "not_found", "throttled",
                    "timeout", "unreachable", "other")


class CallError(Exception):
    """A cloud CLI call failed. `kind` is one of CALL_ERROR_KINDS."""

    def __init__(self, kind: str, message: str = ""):
        super().__init__(f"{kind}: {message}")
        self.kind = kind
        self.message = message


class NotAllowed(Exception):
    """The call is not on the read-only allowlist, so it was never run."""
