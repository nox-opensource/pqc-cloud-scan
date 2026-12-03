#!/usr/bin/env python3
"""PreToolUse hook: blocks Bash and MCP calls that could change a cloud or read secrets.

Reads the hook JSON on stdin. Prints a deny decision and exits 0 to block; prints nothing and exits 0 to allow.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from pqcscan.guard_rules import check_bash, check_mcp  # noqa: E402


def deny(reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": f"pqc-cloud-scan is read-only: {reason}"}}))


def main() -> int:
    try:
        event = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    name = str(event.get("tool_name") or "")
    tool_input = event.get("tool_input") or {}
    try:
        if name == "Bash":
            skill_dir = os.path.dirname(HERE)
            verdicts = [check_bash(str(tool_input.get("command") or ""), d)
                        for d in dict.fromkeys([skill_dir, os.path.realpath(skill_dir)])]
            ok, reason = next((v for v in verdicts if v[0]), verdicts[0])
        elif name.startswith("mcp__"):
            ok, reason = check_mcp(name)
        else:
            return 0
    except Exception as e:  # never let a guard bug turn into an allow for a cloud command
        ok, reason = False, f"the guard could not evaluate this call ({type(e).__name__})"
    if not ok:
        deny(reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
