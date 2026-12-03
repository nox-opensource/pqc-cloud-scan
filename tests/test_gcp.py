import json
import os
import unittest
from unittest import mock

from tests.helpers import FakeRunner, load_fixture as fx
from pqcscan import classify, registry
from pqcscan.clouds import gcp
from pqcscan.context import ScanContext
from pqcscan.engine import run_scan
from pqcscan.errors import CallError, NotAllowed
from pqcscan.preflight import Scope, check_scope

P = "example-project"
SCOPE = Scope(cloud="gcp", id=P, label="Example")


def responses():
    r = {
        "gcp kms locations list": fx("gcp", "kms_locations.json"),
        "gcp kms keyrings list --location global": fx("gcp", "kms_keyrings_global.json"),
        "gcp kms keyrings list --location us-east1": fx("gcp", "kms_keyrings_us-east1.json"),
        "gcp kms keys list --keyring app-ring --location global": fx("gcp", "kms_keys.json"),
        "gcp compute ssl-policies list": fx("gcp", "ssl_policies.json"),
        "gcp compute target-https-proxies list": fx("gcp", "https_proxies.json"),
        "gcp compute target-ssl-proxies list": fx("gcp", "ssl_proxies.json"),
        "gcp compute ssl-certificates list": fx("gcp", "ssl_certificates.json"),
        "gcp certificate-manager certificates list": fx("gcp", "certmanager.json"),
        # FakeRunner doesn't apply the projection: the fixture still carries sharedSecretHash, which must be dropped
        f"gcp compute vpn-tunnels list {gcp.VPN_TUNNELS_FORMAT}": fx("gcp", "vpn_tunnels.json"),
        "gcp iam service-accounts list": fx("gcp", "sa_list.json"),
        f"gcp iam service-accounts keys list --iam-account app@{P}.iam.gserviceaccount.com --managed-by=user":
            fx("gcp", "sa_keys.json"),
        # FakeRunner doesn't apply gcloud's projection, so these fixtures still carry startup scripts and
        # other items: the collector must ignore them too (defense in depth)
        f"gcp compute project-info describe {gcp.PROJECT_METADATA_FORMAT}": fx("gcp", "project_info.json"),
        f"gcp compute instances list {gcp.INSTANCES_METADATA_FORMAT}": fx("gcp", "instances.json"),
        "gcp sql instances list": fx("gcp", "sql_instances.json"),
    }
    for k in ("signer", "pq-signer", "data"):
        r[f"gcp kms keys versions list --key {k} --keyring app-ring --location global"] = \
            fx("gcp", f"kms_versions_{k}.json")
    return r


def collect(name, runner=None):
    c = {x.name: x for x in registry.collectors_for("gcp")}[name]
    ctx = ScanContext("gcp", SCOPE, runner or FakeRunner(responses()), name)
    return c.fn(ctx, "global"), ctx


class GcpTests(unittest.TestCase):
    def setUp(self):
        classify.reset()

    def test_kms_parses_fixture(self):
        assets, _ = collect("gcp.kms")
        self.assertEqual(len(assets), 4)  # every version that still holds key material
        self.assertNotIn("app-ring/signer/v2", {x.name for x in assets})  # DESTROYED: nothing left to fix
        a = {x.name: x for x in assets}["app-ring/signer/v1"]
        self.assertEqual((a.resource_type, a.region, a.attributes["state"]), ("kms_key_version", "global", "ENABLED"))
        use = a.crypto[0]
        self.assertEqual((use.function, use.kind, use.identifier),
                         ("signature", "gcp.kms.algorithm", "RSA_SIGN_PSS_2048_SHA256"))
        data = {x.name: x for x in assets}["app-ring/data/v1"]
        self.assertEqual(data.crypto[0].function, "encryption")

    def test_lb_parses_fixture(self):
        assets, ctx = collect("gcp.lb_tls")
        got = {a.name: (a.crypto[0].identifier, a.region, a.attributes["proxy_kind"], a.attributes["location"])
               for a in assets}
        self.assertEqual(got["web-proxy"], ("DEFERRED", "global", "https", "global"))
        self.assertEqual(got["api-proxy"][0], "DEFAULT")
        self.assertEqual(got["bare-proxy"][0], "DEFAULT")
        self.assertEqual(got["plain" if "plain" in got else "tcp-proxy"][0], "DEFAULT")
        self.assertEqual(got["reg-proxy"], ("DEFERRED", "us-east1", "https", "regional"))
        self.assertEqual(got["foreign-proxy"][0], "UNKNOWN")
        self.assertTrue(ctx.partial_reasons)

    def test_other_collectors_parse_fixtures(self):
        certs, _ = collect("gcp.ssl_certs")
        self.assertEqual({a.name: a.attributes["managed"] for a in certs}, {"web-cert": "true", "self-cert": "false"})
        self.assertEqual(certs[0].crypto[0].kind, "gcp.compute.ssl_cert")
        cm, _ = collect("gcp.certmanager")
        self.assertEqual({a.name: a.attributes["managed"] for a in cm}, {"cm-managed": "true", "cm-self": "false"})
        vpn, _ = collect("gcp.vpn")
        self.assertEqual((vpn[0].crypto[0].identifier, vpn[0].region), ("ikev2", "europe-west1"))
        sa, _ = collect("gcp.sa_keys")
        self.assertEqual((sa[0].resource_type, sa[0].crypto[0].identifier), ("sa_key", "KEY_ALG_RSA_2048"))
        sql, _ = collect("gcp.cloudsql")
        self.assertEqual({a.name: a.crypto[0].identifier for a in sql},
                         {"db-1": "GOOGLE_MANAGED_CAS_CA", "db-2": "GOOGLE_MANAGED_INTERNAL_CA"})

    def test_ssh_metadata_parses_and_keeps_only_type_and_comment(self):
        assets, _ = collect("gcp.ssh_metadata")
        types = sorted(a.crypto[0].identifier for a in assets)
        self.assertEqual(types, ["ecdsa-sha2-nistp256", "ssh-ed25519", "ssh-rsa"])
        self.assertTrue(all(a.attributes["enable_oslogin"] == "FALSE" or a.attributes["level"] == "instance"
                            for a in assets))

    def test_metadata_is_read_through_a_projection_that_drops_other_items(self):
        runner = FakeRunner(responses())
        collect("gcp.ssh_metadata", runner)
        self.assertEqual(runner.calls, [f"gcp compute project-info describe {gcp.PROJECT_METADATA_FORMAT} --project {P}",
                                        f"gcp compute instances list {gcp.INSTANCES_METADATA_FORMAT} --project {P}"])
        for fmt in (gcp.PROJECT_METADATA_FORMAT, gcp.INSTANCES_METADATA_FORMAT):
            self.assertIn('items.filter("key=(ssh-keys enable-oslogin)")', fmt)
            self.assertTrue(fmt.startswith("--format=json("), fmt)
        probe = {c.name: c for c in registry.collectors_for("gcp")}["gcp.ssh_metadata"].probe
        self.assertEqual(probe, ["compute", "project-info", "describe", "--format=json(name)"])
        for c in registry.collectors_for("gcp"):  # no other call can return metadata
            self.assertFalse(c.probe[:3] == ["compute", "instances", "list"], c.name)

    def test_no_secret_fields_kept(self):
        everything = []
        for name in [c.name for c in registry.collectors_for("gcp")]:
            assets, _ = collect(name)
            everything.append(json.dumps([a.to_dict() for a in assets]))
        blob = "\n".join(everything)
        for secret in ("SECRET_TOKEN", "hunter2", "user-data", "BEGIN CERTIFICATE", "AAAAB3Nza", "AAAAC3Nza",
                       "AAAAE2Vj", "*****", "startup-script"):
            self.assertNotIn(secret, blob)

    def test_classification_end_to_end(self):
        r = run_scan(FakeRunner(responses()), [SCOPE])
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual(sorted(cov), sorted(c.name for c in registry.collectors_for("gcp")))
        self.assertEqual(cov["gcp.lb_tls"].status, "partial")  # foreign SSL policy unreadable
        by_rule = {}
        for f in r.findings:
            by_rule.setdefault(f.rule_id, []).append(f)
        sign = by_rule["gcp-kms-signing-classical"]
        self.assertEqual(len(sign), 1)  # the destroyed version of the same key is not a finding
        self.assertEqual((sign[0].category, sign[0].fix_status, sign[0].urgency), ("signing_keys", "fix_available", "later"))
        self.assertEqual({f.asset_name for f in by_rule["gcp-lb-pq-deferred-https-global"]}, {"web-proxy"})
        self.assertNotIn("gcp-lb-pq-deferred-ssl", by_rule)  # tcp-proxy uses a policy with no PQ setting
        lb = by_rule["gcp-lb-pq-deferred-https-global"][0]
        self.assertEqual((lb.category, lb.fix_status, lb.outage_level, lb.urgency, lb.difficulty),
                         ("key_exchange", "fix_available", "Low", "urgent", "Easy"))
        self.assertEqual({f.asset_name for f in by_rule["gcp-lb-pq-deferred-https-regional"]}, {"reg-proxy"})
        for rid, n in (("gcp-compute-ssl-cert-classical", 2), ("gcp-certmanager-classical", 2),
                       ("gcp-vpn-classical-ike", 1), ("gcp-sa-key-classical", 1), ("gcp-ssh-key-classical", 3),
                       ("gcp-cloudsql-server-ca-classical", 2)):
            self.assertEqual(len(by_rule[rid]), n, rid)
            unconfirmed = rid in ("gcp-certmanager-classical", "gcp-ssh-key-classical")
            self.assertEqual(by_rule[rid][0].fix_status, "unconfirmed" if unconfirmed else "no_fix_yet", rid)
            self.assertEqual(by_rule[rid][0].verified, not unconfirmed, rid)
        cmd = sign[0].fix_command
        self.assertIn("gcloud kms keys create signer-mldsa --keyring app-ring --location global "
                      "--purpose asymmetric-signing --default-algorithm pq-sign-ml-dsa-65", cmd)
        self.assertNotIn("{", cmd)
        self.assertIn("ssl-policies update modern-deferred --post-quantum-key-exchange DEFAULT", lb.fix_command)
        reg = by_rule["gcp-lb-pq-deferred-https-regional"][0]
        self.assertIn("ssl-policies update reg-deferred", reg.fix_command)
        self.assertIn("--region us-east1", reg.fix_command)
        self.assertNotIn("{", lb.fix_command + reg.fix_command)
        # unknown: the unlisted KMS algorithm and the unreadable foreign policy
        self.assertEqual(len(by_rule["generic-unknown"]), 2)
        statuses = {(a.name): a.crypto[0].status for a in r.assets if a.resource_type == "kms_key_version"}
        self.assertEqual(statuses["app-ring/pq-signer/v1"], "safe")
        self.assertEqual(statuses["app-ring/data/v1"], "safe")
        lbs = {a.name: a.crypto[0].status for a in r.assets if a.resource_type == "lb_target_proxy"}
        self.assertEqual((lbs["api-proxy"], lbs["bare-proxy"], lbs["web-proxy"]), ("hybrid", "hybrid", "vulnerable"))

    def test_vpn_read_is_projected_so_the_secret_hash_is_never_requested(self):
        runner = FakeRunner(responses())
        collect("gcp.vpn", runner)
        calls = [c for c in runner.calls if "vpn-tunnels" in c]
        self.assertTrue(calls and all("--format=json(name,selfLink,region,ikeVersion)" in c for c in calls), calls)
        probe = {x.name: x for x in registry.collectors_for("gcp")}["gcp.vpn"].probe
        self.assertIn("--format=json(name)", probe)

    def test_probe_not_enabled_is_not_applicable(self):
        msg = "API [cloudkms.googleapis.com] has not been used in project 123 before or it is disabled."
        r = run_scan(FakeRunner(responses(), {"gcp kms locations list": ("not_enabled", msg)}), [SCOPE])
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual(cov["gcp.kms"].status, "not_applicable")
        self.assertEqual(cov["gcp.vpn"].status, "checked")
        base = AdapterTests().runner().responses
        check = check_scope(FakeRunner({**base, **responses()}, {"gcp kms locations list": ("not_enabled", msg)}), SCOPE)
        self.assertIn("gcp.kms", check.not_applicable)

    def test_access_denied_on_one_keyring_is_partial(self):
        runner = FakeRunner(responses(), {"gcp kms keys list --keyring app-ring --location global":
                                          ("access_denied", "PERMISSION_DENIED")})
        r = run_scan(runner, [SCOPE])
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual(cov["gcp.kms"].status, "partial")
        self.assertIn("cloudkms.cryptoKeys.list", cov["gcp.kms"].permission_needed)

    def test_unlisted_identifier_is_unknown(self):
        assets, _ = collect("gcp.kms")
        a = {x.name: x for x in assets}["app-ring/data/v2"]
        classify.classify_asset(a)
        self.assertEqual(a.crypto[0].status, "unknown")

    def test_operations_declared(self):
        for key in responses():
            argv = key.split()[1:]
            self.assertTrue(registry.is_allowed("gcp", argv), key)
        for argv in (["projects", "list"], ["projects", "describe", P], ["projects", "get-iam-policy", P],
                     ["config", "get-value", "project"], ["auth", "list", "--filter=status:ACTIVE"]):
            self.assertTrue(registry.is_allowed("gcp", argv), argv)
        for argv in (["auth", "print-access-token"], ["services", "enable", "x"], ["kms", "keys", "create", "k"],
                     ["projects", "add-iam-policy-binding", P], ["compute", "instances", "get-serial-port-output", "vm"]):
            self.assertFalse(registry.is_allowed("gcp", argv), argv)

    def test_every_algorithm_entry_has_sources_when_positive(self):
        from pqcscan import data
        for e in data.load_cloud_file("gcp")["algorithms"]:
            if e["status"] in ("hybrid", "safe"):
                self.assertTrue(e.get("sources"), e)
                self.assertTrue(all(s["verified"] == "2026-12-03" and s["url"].startswith("https://") for s in e["sources"]))
        for rule in data.load_cloud_file("gcp")["rules"]:
            if rule["fix_status"] != "unconfirmed":
                self.assertTrue(rule.get("sources"), rule["id"])


class AdapterTests(unittest.TestCase):
    def setUp(self):
        # the developer's own gcloud sign-in options must not leak into these tests
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for k in (gcp.IMPERSONATE_ENV, gcp.TOKEN_FILE_ENV):
            os.environ.pop(k, None)

    def runner(self, policy="iam_policy_owner", extra=None):
        r = {"gcp auth list --filter=status:ACTIVE": fx("gcp", "auth_list.json"),
             f"gcp projects describe {P}": {"projectId": P},
             f"gcp projects get-iam-policy {P}": fx("gcp", policy + ".json"),
             "gcp projects list": fx("gcp", "projects_list.json"),
             "gcp config get-value project": P}
        r.update(extra or {})
        return FakeRunner(r)

    def test_scopes(self):
        ad = gcp.ADAPTER
        self.assertEqual([s.id for s in ad.list_scopes(self.runner())], [P])
        self.assertEqual([s.id for s in ad.default_scopes(self.runner())], [P])
        self.assertEqual(ad.default_scopes(self.runner(extra={"gcp config get-value project": None})), [])
        self.assertEqual([s.id for s in ad.resolve(self.runner(), ["a", "b"], [])], ["a", "b"])

    def test_identity_can_write(self):
        i = gcp.ADAPTER.identity(self.runner(), SCOPE)
        self.assertEqual((i.principal, i.kind, i.can_write), ("scanner@example.com", "user", "yes"))
        i = gcp.ADAPTER.identity(self.runner("iam_policy_viewer"), SCOPE)
        self.assertEqual(i.can_write, "unknown")

    def test_identity_with_impersonation_chain_uses_the_last_account(self):
        sa = f"scan@{P}.iam.gserviceaccount.com"
        policy = {"bindings": [{"role": "roles/owner", "members": [f"serviceAccount:{sa}"]},
                               {"role": "roles/editor", "members": ["user:scanner@example.com"]}]}
        r = self.runner(extra={f"gcp projects get-iam-policy {P}": policy})
        r.extra_env = {"CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": f"hop@{P}.iam.gserviceaccount.com,{sa}"}
        i = gcp.ADAPTER.identity(r, SCOPE)
        self.assertEqual((i.principal, i.kind, i.can_write), (sa, "service_account", "yes"))
        self.assertIn(f"--member=serviceAccount:{sa}", gcp.ADAPTER.grant_instructions(i, SCOPE, ["x"]))
        # the editor binding of the base user doesn't count: the service account acts
        policy["bindings"] = policy["bindings"][1:]
        r = self.runner(extra={f"gcp projects get-iam-policy {P}": policy})
        r.extra_env = {"CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": sa}
        self.assertEqual(gcp.ADAPTER.identity(r, SCOPE).can_write, "unknown")

    def test_identity_with_impersonation_property(self):
        sa = f"scan@{P}.iam.gserviceaccount.com"
        r = self.runner(extra={"gcp config get-value auth/impersonate_service_account": sa})
        i = gcp.ADAPTER.identity(r, SCOPE)
        self.assertEqual((i.principal, i.kind), (sa, "service_account"))
        other = Scope(cloud="gcp", id="other-project", label="o")
        r.responses.update({"gcp projects describe other-project": {}, "gcp projects get-iam-policy other-project": {}})
        self.assertEqual(gcp.ADAPTER.identity(r, other).principal, sa)
        self.assertEqual(len([c for c in r.calls if "auth/impersonate_service_account" in c]), 1)  # once per run
        r = self.runner(extra={"gcp config get-value auth/impersonate_service_account": None})
        self.assertEqual(gcp.ADAPTER.identity(r, SCOPE).principal, "scanner@example.com")

    def test_identity_with_access_token_file_needs_no_stored_account(self):
        r = FakeRunner({f"gcp projects describe {P}": {"projectId": P}})  # no auth list, no IAM policy fixture
        r.extra_env = {"CLOUDSDK_AUTH_ACCESS_TOKEN_FILE": "/path/to/token"}
        i = gcp.ADAPTER.identity(r, SCOPE)
        self.assertEqual((i.principal, i.kind, i.can_write), ("access token from file", "access_token", "unknown"))
        self.assertFalse(any(c.startswith("gcp auth list") for c in r.calls), r.calls)
        g = gcp.ADAPTER.grant_instructions(i, SCOPE, ["compute.sslPolicies.list"])
        self.assertIn("--member=MEMBER --role=roles/viewer", g)
        self.assertIn("Replace MEMBER", g)
        self.assertNotIn("access token from file", g)

    def test_identity_not_signed_in(self):
        r = FakeRunner({"gcp auth list --filter=status:ACTIVE": []})
        with self.assertRaises(CallError) as cm:
            gcp.ADAPTER.identity(r, SCOPE)
        self.assertEqual(cm.exception.kind, "not_signed_in")

    def test_hint_and_grant(self):
        self.assertIn("gcloud auth login", gcp.ADAPTER.sign_in_hint(None))
        i = gcp.ADAPTER.identity(self.runner(), SCOPE)
        g = gcp.ADAPTER.grant_instructions(i, SCOPE, ["compute.sslPolicies.list"])
        self.assertIn(f"gcloud projects add-iam-policy-binding {P} --member=user:scanner@example.com --role=roles/viewer", g)
        self.assertIn("--role=roles/iam.securityReviewer", g)
        self.assertIn("--role=roles/cloudkms.viewer", g)
        self.assertNotIn("print-access-token", json.dumps(gcp.ADAPTER.operations))


if __name__ == "__main__":
    unittest.main()
