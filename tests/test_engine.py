import json
import unittest

from tests.core_fixture import RULES, install
from tests.helpers import FakeRunner, TempRules
from pqcscan import registry
from pqcscan.engine import run_scan
from pqcscan.preflight import Scope

SCOPE = Scope(cloud="aws", id="123", label="test", profile="p", regions=["r1"])


class EngineTests(unittest.TestCase):
    def setUp(self):
        self._iso = registry.isolated()
        self._iso.__enter__()

    def tearDown(self):
        self._iso.__exit__(None, None, None)

    def scan(self, **kw):
        responses, errors = install(**kw)
        with TempRules(RULES):
            return run_scan(FakeRunner(responses, errors), [SCOPE])

    def test_classifies_and_finds(self):
        r = self.scan()
        self.assertEqual(sorted(f.rule_id for f in r.findings), ["t-cert", "t-lb", "t-lb"])
        statuses = {a.name: a.crypto[0].status for a in r.assets}
        self.assertEqual(statuses["api"], "hybrid")
        self.assertTrue(all(c.status == "checked" for c in r.coverage))

    def test_access_denied_records_not_checked_with_permission(self):
        r = self.scan(cert_error=("access_denied", "AccessDenied"))
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual(cov["aws.cert"].status, "not_checked")
        self.assertEqual(cov["aws.cert"].permission_needed, "acm:ListCertificates")
        self.assertEqual(cov["aws.lb"].status, "checked")

    def test_not_signed_in_mid_scan_records_coverage(self):
        r = self.scan(lb_error=("not_signed_in", "The SSO session has expired"))
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual((cov["aws.lb"].status, cov["aws.lb"].reason), ("not_checked", "not signed in"))
        self.assertEqual(len([f for f in r.findings if f.rule_id == "t-cert"]), 1)

    def test_organization_policy_denial_is_not_applicable(self):
        r = self.scan(lb_error=("blocked_by_policy", "with an explicit deny in a service control policy"))
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual((cov["aws.lb"].status, cov["aws.lb"].reason, cov["aws.lb"].permission_needed),
                         ("not_applicable", "blocked by an organization policy (SCP)", ""))
        self.assertEqual(cov["aws.cert"].status, "checked")

    def test_timeout_marks_partial(self):
        r = self.scan(lb_error=("timeout", "timed out"))
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual((cov["aws.lb"].status, cov["aws.lb"].reason), ("partial", "timeout"))

    def test_skip_marks_not_checked(self):
        responses, errors = install()
        with TempRules(RULES):
            r = run_scan(FakeRunner(responses, errors), [SCOPE], skip={("123", "aws.cert")})
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual(cov["aws.cert"].reason, "skipped: missing permission")

    def test_output_is_sorted_and_deterministic(self):
        a = self.scan()
        b = self.scan()
        dump = lambda r: json.dumps([f.to_dict() for f in r.findings], sort_keys=True)
        self.assertEqual(dump(a), dump(b))
        self.assertEqual([f.native_id for f in a.findings], sorted(f.native_id for f in a.findings))


if __name__ == "__main__":
    unittest.main()
