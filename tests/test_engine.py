import json
import unittest

from tests.core_fixture import RULES, install
from tests.helpers import FakeRunner, TempRules
from pqcscan import registry
from pqcscan.aggregate import summarize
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

    def test_organization_policy_denial_counts_as_not_checked(self):
        """A service an organization policy blocks was not checked: it must show in the summary, with no grant advice."""
        r = self.scan(lb_error=("blocked_by_policy", "with an explicit deny in a service control policy"))
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual((cov["aws.lb"].status, cov["aws.lb"].permission_needed), ("not_checked", ""))
        self.assertIn("organization policy", cov["aws.lb"].reason)
        self.assertEqual(cov["aws.cert"].status, "checked")
        with TempRules(RULES):
            self.assertEqual(summarize(r, [SCOPE])["rows"]["not_checked"]["aws"], 1)

    def test_region_blocked_for_every_check_is_one_line(self):
        scp = ("blocked_by_policy", "explicit deny in a service control policy")
        r = self.scan(lb_error=scp, cert_error=scp)
        self.assertEqual([(c.collector, c.status) for c in r.coverage], [("all checks", "not_checked")])
        self.assertIn("region blocked by an organization policy", r.coverage[0].reason)

    def test_unreachable_endpoint_is_not_checked_unless_the_region_answers(self):
        """A network failure must never be recorded as "nothing here"."""
        down = ("unreachable", 'Could not connect to the endpoint URL: "https://elasticloadbalancing.r1.amazonaws.com/"')
        r = self.scan(lb_error=down)  # the fake adapter can't confirm the region answers
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual(cov["aws.lb"].status, "not_checked")
        self.assertIn("network problem", cov["aws.lb"].reason)
        responses, errors = install(lb_error=down)
        registry.adapter("aws").region_reachable = lambda runner, scope, region: True
        with TempRules(RULES):
            r = run_scan(FakeRunner(responses, errors), [SCOPE])
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual((cov["aws.lb"].status, cov["aws.lb"].reason),
                         ("not_applicable", "service not offered in this region"))

    def test_timeout_marks_partial(self):
        r = self.scan(lb_error=("timeout", "timed out"))
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual((cov["aws.lb"].status, cov["aws.lb"].reason), ("partial", "timeout"))

    def test_progress_is_reported_as_each_scope_finishes(self):
        responses, errors = install()
        other = Scope(cloud="aws", id="456", label="second", profile="q", regions=["r1"])
        seen = []
        with TempRules(RULES):
            run_scan(FakeRunner(responses, errors), [SCOPE, other],
                     progress=lambda scope, done, total, resources, not_run: seen.append(
                         (scope.id, done, total, resources, not_run)))
        self.assertEqual(seen, [("123", 1, 2, 4, 0), ("456", 2, 2, 4, 0)])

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
