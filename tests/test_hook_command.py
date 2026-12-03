"""The SKILL.md hook command must find guard.py without ${CLAUDE_SKILL_DIR}, which Claude Code
does not set for hook processes (verified 2026-12-03: CLAUDE_PLUGIN_ROOT and CLAUDE_PROJECT_DIR are set)."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_MD = ROOT / "skills" / "pqc-cloud-scan" / "SKILL.md"


def hook_commands():
    text = SKILL_MD.read_text(encoding="utf-8")
    return re.findall(r"command: >-\n\s+(python3 -c .+)", text)


def run_hook(cmd, env_extra, stdin_obj):
    env = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_PLUGIN_ROOT", "CLAUDE_PROJECT_DIR")}
    env.update(env_extra)
    cmd = cmd.replace("python3 -c", f'"{sys.executable}" -c', 1)
    return subprocess.run(cmd, shell=True, input=json.dumps(stdin_obj), capture_output=True, text=True, env=env)


class HookCommandTests(unittest.TestCase):
    def test_every_hook_uses_the_same_locator(self):
        cmds = hook_commands()
        self.assertEqual(len(cmds), 3)  # Bash, MCP tools, and Read|Grep|Glob
        self.assertEqual(len(set(cmds)), 1)
        self.assertNotIn("CLAUDE_SKILL_DIR", "".join(cmds))

    def test_broken_guard_fails_closed(self):
        """Any crash inside the guard must exit 2 (Claude Code blocks the call), never 1 (it would run)."""
        with tempfile.TemporaryDirectory() as plugin, tempfile.TemporaryDirectory() as home:
            scripts = Path(plugin, "skills", "pqc-cloud-scan", "scripts")
            scripts.mkdir(parents=True)
            (scripts / "guard.py").write_text("raise RuntimeError('boom')\n", encoding="utf-8")
            r = run_hook(hook_commands()[0], {"CLAUDE_PLUGIN_ROOT": plugin, "HOME": home},
                         {"tool_name": "Bash", "tool_input": {"command": "aws iam create-user --user-name x"}})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("so this call is blocked", r.stderr)

    def test_missing_python_fails_closed(self):
        cmd = hook_commands()[0].replace("python3 -c", "/nonexistent/python3 -c", 1)
        with tempfile.TemporaryDirectory() as home:
            r = subprocess.run(cmd, shell=True, input="{}", capture_output=True, text=True,
                               env={"HOME": home, "PATH": os.environ.get("PATH", "")})
        self.assertEqual(r.returncode, 2)
        self.assertIn("could not run", r.stderr)

    def test_plugin_install_denies_write(self):
        with tempfile.TemporaryDirectory() as home:
            r = run_hook(hook_commands()[0], {"CLAUDE_PLUGIN_ROOT": str(ROOT), "HOME": home},
                         {"tool_name": "Bash", "tool_input": {"command": "aws iam create-user --user-name x"}})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_plugin_install_allows_read(self):
        with tempfile.TemporaryDirectory() as home:
            r = run_hook(hook_commands()[0], {"CLAUDE_PLUGIN_ROOT": str(ROOT), "HOME": home},
                         {"tool_name": "Bash", "tool_input": {"command": "aws kms list-keys"}})
        self.assertEqual((r.returncode, r.stdout.strip()), (0, ""))

    def test_project_skill_install_is_found(self):
        with tempfile.TemporaryDirectory() as proj, tempfile.TemporaryDirectory() as home:
            dest = Path(proj, ".claude", "skills")
            dest.mkdir(parents=True)
            os.symlink(ROOT / "skills" / "pqc-cloud-scan", dest / "pqc-cloud-scan")
            r = run_hook(hook_commands()[0], {"CLAUDE_PROJECT_DIR": proj, "HOME": home},
                         {"tool_name": "Bash", "tool_input": {"command": "gcloud projects delete p"}})
        self.assertEqual(json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_missing_guard_fails_closed(self):
        with tempfile.TemporaryDirectory() as proj, tempfile.TemporaryDirectory() as home:
            r = run_hook(hook_commands()[0], {"CLAUDE_PROJECT_DIR": proj, "HOME": home},
                         {"tool_name": "Bash", "tool_input": {"command": "ls"}})
        self.assertEqual(r.returncode, 2)
        self.assertIn("guard was not found", r.stderr)


if __name__ == "__main__":
    unittest.main()
