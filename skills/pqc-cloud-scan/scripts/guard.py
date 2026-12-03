#!/usr/bin/env python3
"""PreToolUse hook: blocks Bash and MCP calls that could change a cloud or read secrets, and file reads
of the cloud CLIs' local credential stores.

Reads the hook JSON on stdin. To block it prints a deny decision and exits 0, or exits 2 when the guard
itself can't work (Claude Code blocks the call on exit 2). To allow it prints nothing and exits 0.
The guard fails closed: if it can't load or can't read its input, the call is blocked.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
FILE_TOOLS = ("Read", "Grep", "Glob")


def block(why: str) -> None:
    sys.stderr.write(f"pqc-cloud-scan: the read-only guard {why}, so this call is blocked. "
                     f"Reinstall the skill, or run /clear to leave it.\n")
    sys.exit(2)


try:
    from pqcscan.guard_rules import check_bash, check_file_access, check_mcp  # noqa: E402
except Exception as e:  # a partial or broken install must not turn the guard off
    block(f"could not load ({type(e).__name__})")


def deny(reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": f"pqc-cloud-scan is read-only: {reason}"}}))


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        return 0  # no event: nothing to check
    try:
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("not an object")
    except ValueError:
        block("could not read the hook input")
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
        elif name in FILE_TOOLS:
            ok, reason = check_file_access(json.dumps(tool_input))
        else:
            return 0
    except Exception as e:  # never let a guard bug turn into an allow
        ok, reason = False, f"the guard could not evaluate this call ({type(e).__name__})"
    if not ok:
        deny(reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
