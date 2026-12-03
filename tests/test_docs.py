"""The setup guides must list every permission the registry declares (spec §16: docs can't drift
from what the collectors call)."""
import importlib
import unittest
from pathlib import Path

from pqcscan import registry

REFS = Path(__file__).resolve().parents[1] / "skills" / "pqc-cloud-scan" / "references"


class SetupDocsTests(unittest.TestCase):
    def setUp(self):
        self._iso = registry.isolated()
        self._iso.__enter__()
        registry.clear()
        for name in ("aws", "gcp", "azure"):  # register the real adapters and collectors afresh
            importlib.reload(importlib.import_module(f"pqcscan.clouds.{name}"))

    def tearDown(self):
        self._iso.__exit__(None, None, None)

    def test_each_setup_guide_lists_every_registry_permission(self):
        for cloud in ("aws", "gcp", "azure"):
            text = (REFS / f"setup-{cloud}.md").read_text(encoding="utf-8")
            perms = list(registry.adapter(cloud).permissions)
            for c in registry.collectors_for(cloud):
                perms += c.permissions
            self.assertGreater(len(perms), 5, cloud)
            # an entry may carry a note, e.g. "...certificates/read (data action; role: Key Vault Reader)"
            missing = [p for p in dict.fromkeys(perms) if p.split(" (", 1)[0] not in text]
            self.assertEqual(missing, [], f"setup-{cloud}.md is missing permissions")

    def test_aws_guide_has_an_explicit_data_read_deny(self):
        text = (REFS / "setup-aws.md").read_text(encoding="utf-8")
        self.assertIn('"Effect": "Deny"', text)
        for action in ("secretsmanager:GetSecretValue", "s3:GetObject", "kms:Decrypt", "ssm:GetParameter"):
            self.assertIn(f'"{action}"', text)
        used = {p for c in registry.collectors_for("aws") for p in c.permissions} | set(registry.adapter("aws").permissions)
        deny = text.split('"Action": [', 1)[1].split("]", 1)[0]
        self.assertEqual([p for p in used if f'"{p}"' in deny], [], "the deny must not block what the scan uses")

    def test_azure_guide_never_puts_a_secret_on_the_command_line(self):
        text = (REFS / "setup-azure.md").read_text(encoding="utf-8")
        self.assertNotIn("--skip-assignment", text)
        self.assertNotIn("--password", text)
        self.assertIn("--create-cert", text)


if __name__ == "__main__":
    unittest.main()
