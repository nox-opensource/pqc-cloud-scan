import unittest

from tests.core_fixture import RULES, install
from tests.helpers import FakeRunner, TempRules
from pqcscan import registry
from pqcscan.aggregate import summarize
from pqcscan.engine import run_scan
from pqcscan.preflight import Scope
from pqcscan.render import format_hours, render_report, render_summary

SCOPE = Scope(cloud="aws", id="123", label="test", regions=["r1"])
META = {"date": "2026-12-03", "mode": "summary", "version": "0.1.0"}


class RenderTests(unittest.TestCase):
    def setUp(self):
        self._iso = registry.isolated()
        self._iso.__enter__()
        responses, errors = install()
        with TempRules(RULES):
            self.result = run_scan(FakeRunner(responses, errors), [SCOPE])
        self.summary = summarize(self.result, [SCOPE])

    def tearDown(self):
        self._iso.__exit__(None, None, None)

    def test_summary_has_bold_no_fix_labels(self):
        md = render_summary(self.summary, META)
        self.assertIn("**No fix available yet**", md)
        self.assertIn("**No fix without replacing it**", md)
        self.assertIn("| Classical key exchange (TLS endpoints, VPNs, SFTP) | 2 | 0 | 0 | 2 |", md)

    def test_summary_has_no_resource_names(self):
        md = render_summary(self.summary, META)
        for name in ("arn:lb/web", "example.com", "arn:cert"):
            self.assertNotIn(name, md)

    def test_report_lists_console_link_and_command(self):
        md = render_report(self.result, self.summary, META)
        self.assertIn("[console](https://console.example/web)", md)
        self.assertIn("`aws elbv2 modify-listener --listener-arn arn:lb/web`", md)
        self.assertIn("Used by: arn:lb/web", md)

    def test_group_steps_never_name_one_resource(self):
        """Steps shared by a group use <placeholders>; each resource's own values go in its Fix line."""
        from pqcscan import rules as rules_mod
        from pqcscan.model import Asset, CryptoUse
        rule = {"id": "t-key", "title": "Keys", "resource_type": "key", "function": "signature", "status": ["vulnerable"],
                "category": "signing_keys", "fix_status": "fix_available",
                "fix": {"steps": ["Create a new key next to {attr:key} in {attr:key_ring} ({scope})."],
                        "command": "make-key {attr:key}-new", "docs_url": ""},
                "difficulty": "Medium", "time_hours": {"base": [1, 2], "per_item": [1, 1]},
                "outage": {"level": "Low", "reason": "r"}, "sources": [{"url": "https://docs.example", "verified": "d"}]}
        assets = []
        for key in ("alpha", "beta"):
            a = Asset(cloud="gcp", scope="p1", region="global", service="kms", resource_type="key", name=key,
                      native_id=f"id/{key}", attributes={"key": key, "key_ring": f"ring-{key}"})
            a.crypto.append(CryptoUse("signature", "k", "RSA", "e", status="vulnerable"))
            assets.append(a)
        with TempRules({"gcp": {"cloud": "gcp", "rules_version": "t", "algorithms": [], "rules": [rule]}}):
            findings = rules_mod.evaluate(assets)
        from pqcscan.engine import ScanResult
        result = ScanResult(assets=assets, findings=findings, coverage=[])
        md = render_report(result, summarize(result, [Scope(cloud="gcp", id="p1", label="p1")]), META)
        self.assertIn("1. Create a new key next to <key> in <key ring> (<project>).", md)
        self.assertNotIn("next to alpha", md)
        self.assertNotIn("next to beta", md)
        self.assertIn("`make-key alpha-new`", md)
        self.assertIn("`make-key beta-new`", md)
        self.assertEqual(findings[0].fix_steps, ["Create a new key next to alpha in ring-alpha (p1)."])

    def test_format_hours(self):
        self.assertEqual(format_hours(1, 3), "~1–3 hours")
        self.assertEqual(format_hours(8, 24), "~1–3 days")
        self.assertEqual(format_hours(80, 160), "~2–4 weeks")


if __name__ == "__main__":
    unittest.main()
