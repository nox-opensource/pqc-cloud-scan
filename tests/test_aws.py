from __future__ import annotations

import json
import unittest

from tests.helpers import FakeRunner, load_fixture
from pqcscan import classify, data, registry
from pqcscan.clouds import aws
from pqcscan.context import ScanContext
from pqcscan.engine import run_scan
from pqcscan.preflight import Scope, check_scope
from pqcscan.runner import check_allowed

SCOPE = Scope(cloud="aws", id="111122223333", label="test", profile="p", regions=["us-east-1"])
KEYS = [f"1111aaaa-0000-4000-8000-00000000000{i}" for i in range(1, 8)]
ACM_TYPES = ",".join(aws.ACM_KEY_TYPES)


def fx(name):
    return load_fixture("aws", name + ".json")


def responses():
    r = {
        "aws sts get-caller-identity": fx("sts_get_caller_identity"),
        "aws ec2 describe-regions --filters Name=opt-in-status,Values=opt-in-not-required,opted-in": fx("ec2_describe_regions"),
        "aws iam list-attached-role-policies --role-name ExampleAdminRole": fx("iam_list_attached_role_policies"),
        "aws kms list-keys": fx("kms_list_keys"),
        "aws kms list-aliases": fx("kms_list_aliases"),
        f"aws acm list-certificates --includes keyTypes={ACM_TYPES}": fx("acm_list_certificates"),
        "aws iam list-server-certificates": fx("iam_list_server_certificates"),
        "aws elbv2 describe-load-balancers": fx("elbv2_describe_load_balancers"),
        "aws elb describe-load-balancers": fx("elb_describe_load_balancers"),
        f"aws cloudfront list-distributions --query {aws.CLOUDFRONT_QUERY}": fx("cloudfront_list_distributions"),
        "aws apigateway get-domain-names": fx("apigateway_get_domain_names"),
        "aws apigateway get-rest-apis": fx("apigateway_get_rest_apis"),
        "aws apigatewayv2 get-apis": fx("apigatewayv2_get_apis"),
        "aws apigatewayv2 get-domain-names": fx("apigatewayv2_get_domain_names"),
        "aws transfer list-servers": fx("transfer_list_servers"),
        f"aws transfer describe-server --server-id s-1111aaaa2222bbbb3 --query {aws.TRANSFER_QUERY}": fx("transfer_describe_server_1"),
        f"aws transfer describe-server --server-id s-4444cccc5555dddd6 --query {aws.TRANSFER_QUERY}": fx("transfer_describe_server_2"),
        "aws transfer list-host-keys --server-id s-1111aaaa2222bbbb3": fx("transfer_list_host_keys"),
        f"aws ec2 describe-vpn-connections --query {aws.VPN_QUERY}": fx("ec2_describe_vpn_connections"),
        "aws ec2 describe-key-pairs": fx("ec2_describe_key_pairs"),
        f"aws rds describe-db-instances --query {aws.RDS_QUERY}": fx("rds_describe_db_instances"),
    }
    for i in range(1, 7):
        r[f"aws kms describe-key --key-id {KEYS[i - 1]}"] = fx(f"kms_describe_key_{i}")
    for i in (1, 2):
        r[f"aws acm describe-certificate --certificate-arn arn:aws:acm:us-east-1:111122223333:certificate/2222bbbb-0000-4000-8000-00000000000{i}"] = fx(f"acm_describe_certificate_{i}")
    la = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/%s/%s/aaaaaaaaaaaaaaaa"
    r["aws elbv2 describe-listeners --load-balancer-arn " + la % ("app", "example-alb")] = fx("elbv2_describe_listeners_alb")
    r["aws elbv2 describe-listeners --load-balancer-arn " + la % ("net", "example-nlb")] = fx("elbv2_describe_listeners_nlb")
    return r


def errors(extra=None):
    e = {f"aws kms describe-key --key-id {KEYS[6]}": ("access_denied", "AccessDeniedException: not authorized")}
    e.update(extra or {})
    return e


def collect(name, errs=None, resp=None):
    c = {x.name: x for x in registry.collectors_for("aws")}[name]
    ctx = ScanContext("aws", SCOPE, FakeRunner(resp or responses(), errs or {}), name)
    return c.fn(ctx, "us-east-1"), ctx


class AwsCollectorTests(unittest.TestCase):
    def by_type(self, assets):
        out = {}
        for a in assets:
            out.setdefault(a.resource_type, []).append(a)
        return out

    def test_kms_parses_fixture(self):
        assets, ctx = collect("aws.kms", errors())
        self.assertEqual(len(assets), 6)
        a = {x.native_id.rsplit("/", 1)[1]: x for x in assets}[KEYS[0]]
        self.assertEqual(a.resource_type, "kms_key")
        self.assertEqual(a.name, "alias/example-signing")
        self.assertEqual((a.crypto[0].function, a.crypto[0].kind, a.crypto[0].identifier),
                         ("signature", "aws.kms.key_spec", "RSA_2048"))
        self.assertEqual(a.attributes, {"key_manager": "CUSTOMER", "key_state": "Enabled", "key_usage": "SIGN_VERIFY"})
        funcs = {x.crypto[0].identifier: x.crypto[0].function for x in assets}
        self.assertEqual(funcs["ECC_NIST_P256"], "key_exchange")
        self.assertEqual(funcs["HMAC_256"], "mac")
        self.assertEqual(funcs["RSA_3072"], "encryption")
        self.assertTrue(ctx.partial_reasons)
        self.assertIn("kms:DescribeKey", ctx.partial_permissions[0])

    def test_acm_parses_fixture_and_asks_for_all_key_types(self):
        assets, _ = collect("aws.acm")
        self.assertEqual(len(assets), 2)
        a = [x for x in assets if x.name == "www.example.com"][0]
        self.assertEqual(a.resource_type, "acm_certificate")
        self.assertEqual(a.crypto[0].kind, "aws.acm.key_algorithm")
        self.assertEqual(a.crypto[0].identifier, "RSA-2048")
        self.assertEqual((a.attributes["type"], a.attributes["in_use"]), ("AMAZON_ISSUED", "true"))
        self.assertEqual(len(a.used_by), 1)
        b = [x for x in assets if x.name == "api.example.com"][0]
        self.assertEqual(b.attributes["in_use"], "false")
        runner = FakeRunner(responses())
        c = {x.name: x for x in registry.collectors_for("aws")}["aws.acm"]
        c.fn(ScanContext("aws", SCOPE, runner, "aws.acm"), "us-east-1")
        self.assertTrue(any("keyTypes=" + ACM_TYPES in call for call in runner.calls))

    def test_iam_server_certs_parses_fixture(self):
        assets, _ = collect("aws.iam_server_certs")
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].region, "global")
        self.assertEqual((assets[0].crypto[0].kind, assets[0].crypto[0].identifier), ("aws.iam.server_cert", "x509"))

    def test_elbv2_parses_fixture_https_and_tls_only(self):
        assets, _ = collect("aws.elbv2")
        self.assertEqual(len(assets), 2)  # the HTTP :80 listener is skipped
        alb = [a for a in assets if a.attributes["lb_type"] == "application"][0]
        self.assertEqual(alb.resource_type, "elb_listener")
        self.assertEqual(alb.crypto[0].identifier, "ELBSecurityPolicy-TLS13-1-2-2021-06")
        self.assertEqual(alb.attributes["internet_facing"], "true")
        self.assertTrue(alb.native_id.startswith("arn:aws:elasticloadbalancing"))
        nlb = [a for a in assets if a.attributes["lb_type"] == "network"][0]
        self.assertEqual(nlb.attributes["internet_facing"], "false")

    def test_elb_classic_parses_fixture(self):
        assets, _ = collect("aws.elb_classic")
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].resource_type, "clb_listener")
        self.assertEqual((assets[0].crypto[0].kind, assets[0].crypto[0].identifier), ("aws.clb.listener", "classic"))

    def test_cloudfront_parses_fixture(self):
        assets, _ = collect("aws.cloudfront")
        by = {a.native_id.rsplit("/", 1)[1]: a for a in assets}
        self.assertEqual([c.kind for c in by["E1EXAMPLE111"].crypto], ["aws.cloudfront.viewer", "aws.cloudfront.origin"])
        self.assertEqual(by["E1EXAMPLE111"].crypto[0].identifier, "TLSv1.2_2021")
        self.assertEqual([c.kind for c in by["E2EXAMPLE222"].crypto], ["aws.cloudfront.viewer"])  # S3 origin
        self.assertEqual(by["E2EXAMPLE222"].crypto[0].identifier, "TLSv1")

    def test_apigateway_domain_listed_by_both_api_versions_is_reported_once(self):
        """A regional custom domain shows up in apigateway and apigatewayv2; the v1 view has its real policy."""
        resp = responses()
        resp["aws apigatewayv2 get-domain-names"] = {"Items": [
            {"DomainName": "API.example.com", "DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_2"}]},
            {"DomainName": "http.example.com", "DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_2"}]}]}
        assets, _ = collect("aws.apigateway", resp=resp)
        names = sorted((a.resource_type, a.name) for a in assets if "domain" in a.resource_type)
        self.assertEqual(names, [("apigw_domain", "api.example.com"), ("apigw_domain", "edge.example.com"),
                                 ("apigw_v2_domain", "http.example.com")])

    def test_region_reachable_asks_sts_in_that_region(self):
        runner = FakeRunner(responses(), {})
        self.assertTrue(aws.ADAPTER.region_reachable(runner, SCOPE, "eu-west-1"))
        self.assertIn("--region eu-west-1", [c for c in runner.calls if "sts get-caller-identity" in c][-1])
        down = FakeRunner(responses(), {"aws sts get-caller-identity": ("unreachable", "Could not connect")})
        self.assertFalse(aws.ADAPTER.region_reachable(down, SCOPE, "eu-west-1"))

    def test_apigateway_parses_fixture(self):
        assets, _ = collect("aws.apigateway")
        by = self.by_type(assets)
        self.assertEqual(sorted(by), ["apigw_domain", "apigw_rest_api", "apigw_v2_api", "apigw_v2_domain"])
        rest = {a.name: a for a in by["apigw_rest_api"]}
        self.assertEqual(rest["example-rest"].crypto[0].identifier, "TLS_1_0")  # empty means TLS_1_0
        self.assertEqual(rest["example-rest"].native_id, "abc123def4")
        self.assertTrue(rest["example-private"].crypto[0].identifier.endswith("PQ_2025_09"))
        self.assertEqual(by["apigw_v2_api"][0].attributes["protocol"], "HTTP")
        self.assertEqual(by["apigw_v2_api"][0].crypto[0].kind, "aws.apigwv2.security_policy")
        self.assertEqual({a.attributes["endpoint_type"] for a in by["apigw_domain"]}, {"REGIONAL", "EDGE"})

    def test_transfer_parses_fixture_skips_ftps_only(self):
        assets, _ = collect("aws.transfer")
        by = self.by_type(assets)
        self.assertEqual(len(by["transfer_server"]), 1)
        self.assertEqual(by["transfer_server"][0].crypto[0].identifier, "TransferSecurityPolicy-2024-01")
        self.assertEqual((by["transfer_host_key"][0].crypto[0].kind, by["transfer_host_key"][0].crypto[0].identifier),
                         ("aws.transfer.host_key", "ssh-rsa"))

    def test_vpn_parses_fixture(self):
        assets, _ = collect("aws.vpn")
        self.assertEqual(len(assets), 2)  # the deleted connection is skipped
        t = {a.attributes["outside_ip"]: a for a in assets}
        self.assertEqual(t["203.0.113.11"].crypto[0].identifier, "dh:20")
        self.assertEqual(t["203.0.113.10"].crypto[0].identifier, "dh:2,5,14,15,16,17,18,19,20,21,22,23,24")
        self.assertEqual(t["203.0.113.10"].resource_type, "vpn_tunnel")

    def test_vpn_without_groups_is_default(self):
        self.assertEqual(aws._dh_groups({"OutsideIpAddress": "x"}), "default")

    def test_ec2_keypairs_parses_fixture(self):
        assets, _ = collect("aws.ec2_keypairs")
        self.assertEqual(sorted(a.crypto[0].identifier for a in assets), ["ed25519", "rsa"])
        self.assertEqual(assets[0].resource_type, "ec2_key_pair")

    def test_rds_parses_fixture(self):
        assets, _ = collect("aws.rds")
        self.assertEqual(len(assets), 1)
        self.assertEqual((assets[0].crypto[0].kind, assets[0].crypto[0].identifier), ("aws.rds.ca", "rds-ca-rsa2048-g1"))
        self.assertEqual(assets[0].attributes["engine"], "postgres")


class AwsScanTests(unittest.TestCase):
    def setUp(self):
        data.set_rules_dir(None)
        classify.reset()

    def scan(self, errs=None):
        return run_scan(FakeRunner(responses(), errors(errs)), [SCOPE])

    def test_classification_end_to_end(self):
        r = self.scan()
        by_rule = {}
        for f in r.findings:
            by_rule.setdefault(f.rule_id, []).append(f)
        expect = {
            "aws-kms-signing-key": ("signing_keys", "fix_available"),
            "aws-kms-rsa-encryption-key": ("data_keys", "fix_available"),
            "aws-kms-ecc-key-agreement": ("key_exchange", "unconfirmed"),
            "aws-acm-classical-certificate": ("certificates", "no_fix_yet"),
            "aws-iam-server-certificate": ("certificates", "no_fix_yet"),
            "aws-elb-classical-kex": ("key_exchange", "fix_available"),
            "aws-clb-classical-kex": ("key_exchange", "no_fix_without_replacing"),
            "aws-cloudfront-origin-unknown": ("unknown", "unconfirmed"),
            "aws-apigw-edge-unconfirmed": ("key_exchange", "unconfirmed"),
            "aws-apigw-domain-classical-kex": ("key_exchange", "fix_available"),
            "aws-apigw-api-classical-kex": ("key_exchange", "fix_available"),
            "aws-apigwv2-fixed-tls": ("key_exchange", "no_fix_without_replacing"),
            "aws-apigwv2-domain-fixed-tls": ("key_exchange", "no_fix_without_replacing"),
            "aws-transfer-classical-kex": ("key_exchange", "fix_available"),
            "aws-transfer-host-key": ("signing_keys", "no_fix_yet"),
            "aws-vpn-classical-kex": ("key_exchange", "unconfirmed"),
            "aws-ec2-keypair": ("signing_keys", "no_fix_yet"),
            "aws-rds-ca": ("certificates", "no_fix_yet"),
        }
        for rid, (cat, fs) in expect.items():
            self.assertIn(rid, by_rule, rid)
            self.assertEqual((by_rule[rid][0].category, by_rule[rid][0].fix_status), (cat, fs), rid)
        self.assertEqual(len(by_rule["aws-vpn-classical-kex"]), 2)
        self.assertEqual(len(by_rule["aws-ec2-keypair"]), 2)
        self.assertEqual(len(by_rule["aws-acm-classical-certificate"]), 2)
        # no generic fallbacks: every vulnerable or unknown use matched a rule
        self.assertEqual([f.rule_id for f in r.findings if f.rule_id.startswith("generic-")], [])

    def test_hybrid_and_safe_produce_no_findings(self):
        r = self.scan()
        st = {(a.resource_type, a.crypto[0].identifier): a.crypto[0].status for a in r.assets}
        self.assertEqual(st[("elb_listener", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")], "hybrid")
        self.assertEqual(st[("cloudfront_distribution", "TLSv1.2_2021")], "hybrid")
        self.assertEqual(st[("apigw_rest_api", "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09")], "hybrid")
        self.assertEqual(st[("kms_key", "ML_DSA_65")], "safe")
        self.assertEqual(st[("kms_key", "SYMMETRIC_DEFAULT")], "safe")
        self.assertEqual(st[("kms_key", "HMAC_256")], "safe")
        flagged = {f.native_id for f in r.findings}
        for a in r.assets:
            if a.crypto[0].status in ("hybrid", "safe") and len(a.crypto) == 1:
                self.assertNotIn(a.native_id, flagged)

    def test_findings_have_complete_fix_fields(self):
        r = self.scan()
        for f in r.findings:
            if f.fix_status != "unconfirmed":
                self.assertTrue(f.verified, f.rule_id)
                self.assertTrue(f.sources and f.sources[0]["verified"] == "2026-12-03", f.rule_id)
            self.assertTrue(f.console_url, f.rule_id)
        fix = [f for f in r.findings if f.rule_id == "aws-elb-classical-kex"][0]
        self.assertIn("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", fix.fix_command)
        self.assertIn(fix.native_id, fix.fix_command)
        self.assertIn("us-east-1", fix.fix_command)
        self.assertEqual(fix.difficulty, "Easy")
        self.assertEqual(fix.outage_level, "Low")

    def test_apigw_domain_fix_names_the_domain_not_the_arn(self):
        r = self.scan()
        fixes = [f for f in r.findings if f.resource_type == "apigw_domain" and f.fix_command]
        self.assertTrue(fixes)
        for f in fixes:
            self.assertIn(f"--domain-name {f.asset_name} ", f.fix_command)
            self.assertNotIn("arn:", f.fix_command)

    def test_coverage_partial_for_unreadable_key(self):
        r = self.scan()
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual(cov["aws.kms"].status, "partial")
        self.assertIn("kms:DescribeKey", cov["aws.kms"].permission_needed)
        self.assertEqual(cov["aws.elbv2"].status, "checked")

    def test_unlisted_identifier_is_unknown(self):
        resp = responses()
        resp[f"aws rds describe-db-instances --query {aws.RDS_QUERY}"] = {"DBInstances": [
            {"DBInstanceIdentifier": "x", "CACertificateIdentifier": "rds-ca-future-pq-1", "Engine": "mysql"}]}
        r = run_scan(FakeRunner(resp, errors()), [SCOPE])
        a = [a for a in r.assets if a.resource_type == "rds_instance"][0]
        self.assertEqual(a.crypto[0].status, "unknown")
        self.assertIn("generic-unknown", [f.rule_id for f in r.findings if f.native_id == a.native_id])

    def test_unlisted_kms_spec_is_unknown_not_safe(self):
        resp = responses()
        resp["aws kms list-keys"] = {"Keys": [{"KeyId": KEYS[0]}]}
        m = fx("kms_describe_key_1")
        m["KeyMetadata"]["KeySpec"] = "FUTURE_SPEC_9"
        resp[f"aws kms describe-key --key-id {KEYS[0]}"] = m
        r = run_scan(FakeRunner(resp, {}), [SCOPE])
        a = [a for a in r.assets if a.resource_type == "kms_key"][0]
        self.assertEqual(a.crypto[0].status, "unknown")

    def test_probe_not_enabled_is_not_applicable(self):
        runner = FakeRunner(responses(), {"aws cloudfront list-distributions --max-items 1 --query DistributionList.Items[0].Id": ("not_enabled", "OptInRequired")})
        runner.responses["aws cloudfront list-distributions --max-items 1 --query DistributionList.Items[0].Id"] = {}
        for c in registry.collectors_for("aws"):
            key = "aws " + " ".join(c.probe)
            runner.responses.setdefault(key, {})
        check = check_scope(runner, SCOPE)
        self.assertTrue(check.signed_in)
        self.assertEqual(check.not_applicable, ["aws.cloudfront"])
        self.assertEqual(check.missing, [])
        self.assertEqual(check.identity.can_write, "yes")

    def test_access_denied_probe_lists_permissions(self):
        runner = FakeRunner(responses(), {"aws rds describe-db-instances --max-items 1": ("access_denied", "AccessDenied")})
        for c in registry.collectors_for("aws"):
            runner.responses.setdefault("aws " + " ".join(c.probe), {})
        check = check_scope(runner, SCOPE)
        self.assertEqual([m["collector"] for m in check.missing], ["aws.rds"])
        self.assertIn("SecurityAudit", check.grant)
        self.assertIn("ViewOnlyAccess", check.grant)

    def probe_runner(self, errs=None):
        runner = FakeRunner(responses(), errs or {})
        for c in registry.collectors_for("aws"):
            runner.responses.setdefault("aws " + " ".join(c.probe), {})
        return runner

    def test_access_check_probes_us_east_1_not_the_first_region(self):
        scope = Scope(cloud="aws", id="111122223333", label="t", profile="p",
                      regions=["af-south-1", "ap-east-1", "eu-west-1", "us-east-1"])
        runner = self.probe_runner()
        import os
        from unittest import mock
        with mock.patch.dict(os.environ, {"AWS_CONFIG_FILE": os.devnull}, clear=True):
            check = check_scope(runner, scope)
        self.assertEqual(check.probe_region, "us-east-1")
        probes = [c for c in runner.calls if "--max-items 1" in c or "describe-key-pairs" in c]
        self.assertTrue(probes)
        self.assertTrue(all("--region us-east-1" in c for c in probes), probes)

    def test_probe_region_prefers_the_configured_region_in_scope(self):
        import os
        import tempfile
        from unittest import mock
        with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as fh:
            fh.write("[default]\nregion = us-west-2\n[profile p]\nsso_region = us-east-1\nregion = eu-west-1\n")
        try:
            scope = Scope(cloud="aws", id="1", label="t", profile="p", regions=["af-south-1", "eu-west-1", "us-east-1"])
            with mock.patch.dict(os.environ, {"AWS_CONFIG_FILE": fh.name}, clear=True):
                self.assertEqual(aws.ADAPTER.probe_region(scope), "eu-west-1")
                scope.profile = None  # default credentials: the [default] section, not in scope here
                self.assertEqual(aws.ADAPTER.probe_region(scope), "us-east-1")
                scope.regions = ["af-south-1", "us-west-2"]
                self.assertEqual(aws.ADAPTER.probe_region(scope), "us-west-2")
            with mock.patch.dict(os.environ, {"AWS_CONFIG_FILE": os.devnull}, clear=True):
                self.assertEqual(aws.ADAPTER.probe_region(Scope(cloud="aws", id="1", label="t", regions=["eu-west-1"])),
                                 "eu-west-1")  # us-east-1 isn't scanned: stay inside the scope
            with mock.patch.dict(os.environ, {"AWS_REGION": "af-south-1", "AWS_CONFIG_FILE": fh.name}, clear=True):
                self.assertEqual(aws.configured_region("p"), "af-south-1")
        finally:
            os.unlink(fh.name)

    def test_organization_policy_denial_in_probe_is_not_missing_access(self):
        scp = ("blocked_by_policy", "User: x is not authorized to perform: kms:ListKeys with an explicit deny in a "
                                    "service control policy")
        runner = self.probe_runner({"aws kms list-keys --max-items 1": scp})
        check = check_scope(runner, SCOPE)
        self.assertEqual(check.missing, [])
        self.assertEqual(check.grant, "")
        self.assertEqual((check.not_applicable, check.blocked_by_policy), (["aws.kms"], ["aws.kms"]))

    def test_organization_policy_denial_on_one_key_is_partial(self):
        scp = ("blocked_by_policy", "explicit deny in a service control policy")
        assets, ctx = collect("aws.kms", errors({f"aws kms describe-key --key-id {KEYS[0]}": scp}))
        self.assertEqual(len(assets), 5)
        self.assertTrue(ctx.partial_reasons)

    def test_operations_declared(self):
        resp = responses()
        for key in resp:
            argv = key.split()[1:]
            check_allowed("aws", argv)  # raises NotAllowed if undeclared
        for c in registry.collectors_for("aws"):
            check_allowed("aws", c.probe)
        for op in aws.ADAPTER.operations:
            self.assertTrue(registry.is_allowed("aws", list(op)))

    def test_secret_bearing_calls_use_projections(self):
        runner = FakeRunner(responses(), errors())
        run_scan(runner, [SCOPE])
        vpn = [c for c in runner.calls if " ec2 describe-vpn-connections" in c or c.startswith("aws ec2 describe-vpn-connections")]
        self.assertTrue(vpn)
        for c in vpn:
            self.assertIn("--query", c)
            self.assertNotIn("PreSharedKey", c)
            self.assertNotIn("CustomerGatewayConfiguration", c)
        for op in ("cloudfront list-distributions", "transfer describe-server", "rds describe-db-instances"):
            self.assertTrue(all("--query" in c for c in runner.calls if c.startswith("aws " + op)), op)

    def test_vpn_projected_list_output(self):
        resp = responses()
        resp[f"aws ec2 describe-vpn-connections --query {aws.VPN_QUERY}"] = [
            {"VpnConnectionId": "vpn-1", "State": "available", "Options": {"TunnelOptions": [
                {"OutsideIpAddress": "203.0.113.5", "Phase1DHGroupNumbers": [{"Value": 20}], "Phase2DHGroupNumbers": None}]}}]
        assets, _ = collect("aws.vpn", resp=resp)
        self.assertEqual(assets[0].crypto[0].identifier, "dh:20")

    def test_cloudfront_projected_list_output(self):
        resp = responses()
        resp[f"aws cloudfront list-distributions --query {aws.CLOUDFRONT_QUERY}"] = [
            {"Id": "E1", "ARN": "arn:aws:cloudfront::111122223333:distribution/E1", "DomainName": "d.cloudfront.net",
             "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021"},
             "Origins": {"Items": [{"CustomOriginConfig": {"OriginProtocolPolicy": "https-only"}}, {"CustomOriginConfig": None}]}}]
        assets, _ = collect("aws.cloudfront", resp=resp)
        self.assertEqual([c.kind for c in assets[0].crypto], ["aws.cloudfront.viewer", "aws.cloudfront.origin"])
        resp[f"aws cloudfront list-distributions --query {aws.CLOUDFRONT_QUERY}"] = None
        self.assertEqual(collect("aws.cloudfront", resp=resp)[0], [])

    def test_ml_kem_usage_is_key_exchange(self):
        resp = responses()
        resp["aws kms list-keys"] = {"Keys": [{"KeyId": KEYS[0]}]}
        m = fx("kms_describe_key_1")
        m["KeyMetadata"].update(KeySpec="ML_KEM_768", KeyUsage="ENCAPSULATE_DECAPSULATE")
        resp[f"aws kms describe-key --key-id {KEYS[0]}"] = m
        assets, _ = collect("aws.kms", resp=resp)
        self.assertEqual((assets[0].crypto[0].function, assets[0].attributes["key_usage"]),
                         ("key_exchange", "ENCAPSULATE_DECAPSULATE"))

    def test_every_allowed_operation_is_a_read(self):
        for service, op in registry.allowed_operations("aws"):
            self.assertRegex(op, r"^(describe|list|get)-|^(get-caller-identity)$", f"{service} {op}")

    def test_no_secret_fields_kept(self):
        r = self.scan()
        blob = json.dumps([a.to_dict() for a in r.assets])
        self.assertNotIn("EXAMPLE-SECRET-NOT-REAL", blob)
        self.assertNotIn("PreSharedKey", blob)
        self.assertNotIn("example description", blob)
        self.assertNotIn("EXAMPLEFINGERPRINT", blob)
        self.assertNotIn("example-db.abcdef", blob)  # DB endpoint

    def test_rules_file_policy(self):
        rules = data.load_cloud_file("aws")
        for a in rules["algorithms"]:
            if a["status"] in ("hybrid", "safe"):
                self.assertTrue(a.get("sources"), a)
        for rule in rules["rules"]:
            self.assertTrue(rule["fix"]["steps"], rule["id"])
            self.assertIn(rule["difficulty"], ("Easy", "Medium", "Hard"))
            if rule["fix_status"] != "unconfirmed":
                self.assertTrue(rule["sources"], rule["id"])
        for entry in rules["algorithms"] + rules["rules"]:
            for s in entry.get("sources", []):
                self.assertEqual(s["verified"], "2026-12-03")
                self.assertTrue(s["url"].startswith("https://docs.aws.amazon.com/"), s)


class AwsAdapterTests(unittest.TestCase):
    def runner(self, extra=None, errs=None):
        r = responses()
        r.update(extra or {})
        return FakeRunner(r, errs or {})

    def test_resolve_uses_account_id_and_regions(self):
        scopes = aws.ADAPTER.resolve(self.runner(), ["prod-profile"], [])
        self.assertEqual(len(scopes), 1)
        self.assertEqual((scopes[0].id, scopes[0].profile, scopes[0].regions),
                         ("111122223333", "prod-profile", ["eu-west-1", "us-east-1"]))
        scopes = aws.ADAPTER.resolve(self.runner(), ["prod-profile"], ["eu-west-1"])
        self.assertEqual(scopes[0].regions, ["eu-west-1"])

    def _default_scope(self, env):
        import os
        from unittest import mock
        runner = self.runner()
        with mock.patch.dict(os.environ, env, clear=True):
            scope = aws.ADAPTER.default_scopes(runner)[0]
        return scope, runner

    def test_default_scopes_use_the_cli_credential_chain_without_a_profile(self):
        # environment keys, web identity, container credentials, AWS_DEFAULT_PROFILE, instance roles and
        # the default profile are all found by the AWS CLI itself when no --profile is passed
        for env in ({"AWS_ACCESS_KEY_ID": "x", "AWS_SESSION_TOKEN": "y"},
                    {"AWS_WEB_IDENTITY_TOKEN_FILE": "/t", "AWS_ROLE_ARN": "arn:aws:iam::111122223333:role/r"},
                    {"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/x"},
                    {"AWS_DEFAULT_PROFILE": "other"}, {}):
            scope, runner = self._default_scope(env)
            self.assertIsNone(scope.profile, env)
            self.assertEqual(scope.id, "111122223333")
            self.assertEqual(scope.label, "account 111122223333 (default credentials)")
            self.assertFalse(any("--profile" in c for c in runner.calls), runner.calls)

    def test_default_scopes_aws_profile_wins(self):
        scope, runner = self._default_scope({"AWS_PROFILE": "chain", "AWS_ACCESS_KEY_ID": "x"})
        self.assertEqual(scope.profile, "chain")
        self.assertTrue(any("--profile chain" in c for c in runner.calls))

    def test_identity_for_chained_role_uses_last_role_name(self):
        who = {"Account": "111122223333", "Arn": "arn:aws:sts::111122223333:assumed-role/RoleB/session"}
        runner = self.runner({"aws sts get-caller-identity": who,
                              "aws iam list-attached-role-policies --role-name RoleB": {"AttachedPolicies": [{"PolicyName": "PowerUserAccess"}]}})
        scope = Scope(cloud="aws", id="111122223333", label="e", profile=None)
        self.assertEqual(aws.ADAPTER.identity(runner, scope).can_write, "yes")
        self.assertFalse(any("--profile" in c for c in runner.calls))

    def test_list_scopes_without_profiles_uses_default_credentials(self):
        import os
        from unittest import mock
        runner = self.runner()
        runner.responses["aws configure list-profiles"] = ""
        with mock.patch.dict(os.environ, {}, clear=True):  # for example an instance role
            scopes = aws.ADAPTER.list_scopes(runner)
        self.assertEqual(len(scopes), 1)
        self.assertIsNone(scopes[0].profile)
        runner.errors["aws sts get-caller-identity"] = ("not_signed_in", "Unable to locate credentials")
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(aws.ADAPTER.list_scopes(runner), [])

    def test_list_scopes_shows_expired_profiles_and_hides_unreachable_ones(self):
        runner = FakeRunner(responses(), {})
        runner.responses["aws configure list-profiles"] = "good\nexpired\nnoaccess\n"
        orig = runner.run

        def run(cloud, argv):
            from pqcscan.errors import CallError
            if "expired" in argv:
                raise CallError("not_signed_in", "Token has expired and refresh failed")
            if "noaccess" in argv:
                raise CallError("other", "ForbiddenException: No access")
            return orig(cloud, argv)
        runner.run = run
        scopes = aws.ADAPTER.list_scopes(runner)
        self.assertEqual([(s.profile, s.status) for s in scopes], [("good", ""), ("expired", "sign-in expired")])
        self.assertIn("aws sso login --profile expired", aws.ADAPTER.sign_in_hint(scopes[1]))

    def test_identity_admin_role_can_write(self):
        ident = aws.ADAPTER.identity(self.runner(), SCOPE)
        self.assertEqual((ident.kind, ident.can_write), ("role", "yes"))

    def test_identity_unknown_when_denied(self):
        ident = aws.ADAPTER.identity(
            self.runner(errs={"aws iam list-attached-role-policies --role-name ExampleAdminRole": ("access_denied", "x")}), SCOPE)
        self.assertEqual(ident.can_write, "unknown")

    def test_identity_user(self):
        who = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:user/example-user"}
        ident = aws.ADAPTER.identity(self.runner({
            "aws sts get-caller-identity": who,
            "aws iam list-attached-user-policies --user-name example-user": {"AttachedPolicies": [{"PolicyName": "ReadOnlyAccess"}]}}), SCOPE)
        self.assertEqual((ident.kind, ident.can_write), ("user", "unknown"))

    def test_sign_in_hint_accepts_none(self):
        self.assertIn("aws sso login", aws.ADAPTER.sign_in_hint(None))
        self.assertIn("--profile p", aws.ADAPTER.sign_in_hint(SCOPE))


if __name__ == "__main__":
    unittest.main()
