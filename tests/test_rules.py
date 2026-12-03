import unittest

from tests.helpers import TempRules
from pqcscan.model import Asset, CryptoUse
from pqcscan.rules import evaluate, group_time

SRC = [{"url": "https://docs.example/official", "verified": "2026-12-03"}]


def rule(rid, **kw):
    r = {"id": rid, "title": rid, "resource_type": "elb_listener", "function": "key_exchange",
         "status": ["vulnerable"], "attributes": {}, "category": "key_exchange", "fix_status": "fix_available",
         "fix": {"steps": ["change {name}"], "command": "aws elbv2 modify-listener --listener-arn {native_id} --region {region}",
                 "docs_url": "https://docs.example"},
         "difficulty": "Easy", "time_hours": {"base": [0.5, 1], "per_item": [0.25, 0.5]},
         "outage": {"level": "Low", "reason": "fallback"}, "sources": SRC}
    r.update(kw)
    return r


def asset(status="vulnerable", function="key_exchange", attrs=None, rtype="elb_listener"):
    a = Asset(cloud="aws", scope="111", region="eu-west-1", service="elbv2", resource_type=rtype,
              name="web", native_id="arn:listener/1", attributes=attrs or {})
    a.crypto.append(CryptoUse(function=function, kind="k", identifier="ELBSecurityPolicy-2016-08",
                              evidence="SslPolicy", status=status))
    return a


def rules_file(rules):
    return {"aws": {"cloud": "aws", "rules_version": "t", "algorithms": [], "rules": rules}}


class RulesTests(unittest.TestCase):
    def test_first_match_wins(self):
        with TempRules(rules_file([rule("first"), rule("second")])):
            f = evaluate([asset()])
        self.assertEqual([x.rule_id for x in f], ["first"])

    def test_attribute_match(self):
        with TempRules(rules_file([rule("internet", attributes={"internet_facing": "true"}), rule("other")])):
            f1 = evaluate([asset(attrs={"internet_facing": "true"})])
            f2 = evaluate([asset(attrs={"internet_facing": "false"})])
        self.assertEqual((f1[0].rule_id, f2[0].rule_id), ("internet", "other"))

    def test_fix_status_without_sources_is_unconfirmed(self):
        with TempRules(rules_file([rule("nosrc", sources=[])])):
            f = evaluate([asset()])
        self.assertEqual(f[0].fix_status, "unconfirmed")
        self.assertFalse(f[0].verified)

    def test_generic_fallback_category(self):
        with TempRules(rules_file([])):
            ke = evaluate([asset()])[0]
            sig = evaluate([asset(function="signature")])[0]
            unk = evaluate([asset(status="unknown")])[0]
        self.assertEqual((ke.category, ke.fix_status, ke.rule_id), ("key_exchange", "unconfirmed", "generic-key_exchange"))
        self.assertEqual(sig.category, "signing_keys")
        self.assertEqual(unk.category, "unknown")

    def test_safe_uses_make_no_findings(self):
        with TempRules(rules_file([rule("r")])):
            self.assertEqual(evaluate([asset(status="safe"), asset(status="hybrid")]), [])

    def test_attribute_placeholders_filled(self):
        r = rule("a", fix={"steps": [], "command": "gcloud compute ssl-policies update {attr:ssl_policy} --x {attr:missing}",
                           "docs_url": ""})
        with TempRules(rules_file([r])):
            f = evaluate([asset(attrs={"ssl_policy": "pol-1"})])[0]
        self.assertEqual(f.fix_command, "gcloud compute ssl-policies update pol-1 --x ")

    def test_group_time(self):
        self.assertEqual(group_time({"base": [0.5, 1], "per_item": [0.25, 0.5]}, 4), (1.5, 3.0))

    def test_command_placeholders_filled(self):
        with TempRules(rules_file([rule("r")])):
            f = evaluate([asset()])[0]
        self.assertEqual(f.fix_command, "aws elbv2 modify-listener --listener-arn arn:listener/1 --region eu-west-1")
        self.assertEqual(f.fix_steps, ["change web"])
        self.assertEqual(f.urgency, "urgent")


if __name__ == "__main__":
    unittest.main()
