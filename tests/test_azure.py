import importlib
import json
import unittest

from tests.helpers import FakeRunner, load_fixture
from pqcscan import classify, data, registry
from pqcscan.context import ScanContext
from pqcscan.engine import run_scan
from pqcscan.errors import CallError, NotAllowed
from pqcscan.model import CryptoUse
from pqcscan.preflight import Scope, check_scope
from pqcscan.runner import check_allowed

S = "00000000-0000-0000-0000-000000000000"
SCOPE = Scope(cloud="azure", id=S, label="Example subscription", regions=[])
SUB = f"https://management.azure.com/subscriptions/{S}"
RG = f"{SUB}/resourceGroups/rg-example"
REST = "azure rest --method get --url "
F = lambda n: load_fixture("azure", n + ".json")  # noqa: E731


def responses():
    return {
        "azure account show": F("account_show"),
        "azure keyvault list": F("keyvault_list"),
        REST + f"{RG}/providers/Microsoft.KeyVault/vaults/vault-a/keys?api-version=2023-07-01": F("kv_keys_vault_a"),
        "azure keyvault certificate list --vault-name vault-a": F("kv_certs_vault_a"),
        "azure keyvault certificate show --vault-name vault-a --name web-cert": F("kv_cert_show_rsa"),
        "azure keyvault certificate show --vault-name vault-a --name ec-cert": F("kv_cert_show_ec"),
        REST + f"{SUB}/providers/Microsoft.Cdn/profiles?api-version=2024-02-01": F("afd_profiles"),
        REST + f"{RG}/providers/Microsoft.Cdn/profiles/afd-example/customDomains?api-version=2026-10-01": F("afd_domains"),
        REST + f"{RG}/providers/Microsoft.Cdn/profiles/afd-example/afdEndpoints?api-version=2024-02-01": F("afd_endpoints"),
        "azure network application-gateway list": F("appgw"),
        "azure webapp list": F("webapps"),
        "azure group list": F("resource_groups"),
        REST + f"{RG}/providers/Microsoft.Network/connections?api-version=2023-09-01": F("vpn_connections_page1"),
        REST + f"{RG}/providers/Microsoft.Network/connections?api-version=2023-09-01&$skiptoken=abc%3D%3D":
            F("vpn_connections_page2"),
        REST + f"{SUB}/resourceGroups/rg-empty/providers/Microsoft.Network/connections?api-version=2023-09-01":
            {"value": []},
        "azure vm list": F("vms"),
        "azure sshkey list": F("sshkeys"),
        "azure storage account list": F("storage_accounts"),
        "azure disk-encryption-set list": F("disk_encryption_sets"),
    }


def errors():
    denied = ("access_denied", "AuthorizationFailed")
    return {
        REST + f"{RG}/providers/Microsoft.KeyVault/vaults/vault-b/keys?api-version=2023-07-01": denied,
        "azure keyvault certificate list --vault-name vault-b": ("access_denied", "Forbidden: caller is not authorized"),
    }


class AzureTests(unittest.TestCase):
    def setUp(self):
        self._iso = registry.isolated()
        self._iso.__enter__()
        import pqcscan.clouds.azure as mod
        self.mod = importlib.reload(mod)
        data.set_rules_dir(None)
        classify.reset()
        self.runner = FakeRunner(responses(), errors())

    def tearDown(self):
        self._iso.__exit__(None, None, None)

    def collect(self, name):
        c = next(c for c in registry.collectors_for("azure") if c.name == name)
        ctx = ScanContext("azure", SCOPE, self.runner, name)
        return c.fn(ctx, "global"), ctx

    # ---- collectors

    def test_keyvault_keys_parses_fixture(self):
        assets, ctx = self.collect("azure.keyvault_keys")
        by = {a.name: a for a in assets}
        rsa = by["vault-a/rsa-sign"]
        self.assertEqual((rsa.resource_type, rsa.region, rsa.attributes["vault"]), ("keyvault_key", "westeurope", "vault-a"))
        self.assertEqual([(u.function, u.kind, u.identifier) for u in rsa.crypto],
                         [("signature", "azure.keyvault.kty", "RSA-2048")])
        self.assertEqual(by["vault-a/ec-wrap"].crypto[0].identifier, "EC-P-256")
        self.assertEqual(by["vault-a/ec-wrap"].crypto[0].function, "encryption")
        self.assertEqual(by["vault-a/aes-key"].crypto[0].identifier, "oct-HSM-256")
        self.assertEqual([u.function for u in by["vault-a/rsa-noops"].crypto], ["encryption"])  # one use per key
        self.assertTrue(rsa.native_id.endswith("/vaults/vault-a/keys/rsa-sign"))
        self.assertIn("keys not readable in some vaults", ctx.partial_reasons)  # vault-b denied

    def test_keyvault_key_with_every_operation_counts_once_as_encryption(self):
        url = REST + f"{RG}/providers/Microsoft.KeyVault/vaults/vault-a/keys?api-version=2023-07-01"
        keys = F("kv_keys_vault_a")
        for k in keys["value"]:
            if k["name"] == "rsa-noops":
                k["properties"]["keyOps"] = ["encrypt", "decrypt", "sign", "verify", "wrapKey", "unwrapKey"]
        self.runner.responses[url] = keys
        assets, _ = self.collect("azure.keyvault_keys")
        by = {a.name: a for a in assets}
        self.assertEqual([u.function for u in by["vault-a/rsa-noops"].crypto], ["encryption"])
        self.assertTrue(all(len(a.crypto) == 1 for a in assets))
        from pqcscan.clouds.azure import _function_from_ops
        self.assertEqual(_function_from_ops(["sign", "verify"]), "signature")
        self.assertEqual(_function_from_ops(["wrapKey", "unwrapKey"]), "encryption")
        self.assertEqual(_function_from_ops([]), "encryption")

    def test_keyvault_certs_parses_fixture_and_reports_denied_vault_as_partial(self):
        assets, ctx = self.collect("azure.keyvault_certs")
        by = {a.name: a for a in assets}
        self.assertEqual(by["vault-a/web-cert"].crypto[0].identifier, "RSA-2048")
        self.assertEqual(by["vault-a/web-cert"].crypto[0].kind, "azure.keyvault.cert_kty")
        self.assertEqual(by["vault-a/ec-cert"].crypto[0].identifier, "EC-P-256")
        self.assertEqual(by["vault-a/web-cert"].native_id, "https://vault-a.vault.azure.net/certificates/web-cert")
        self.assertEqual(len(ctx.partial_reasons), 1)
        self.assertIn("vault-b", ctx.partial_reasons[0])

    def test_frontdoor_parses_fixture(self):
        assets, _ = self.collect("azure.frontdoor")
        doms = {a.name: a.crypto[0].identifier for a in assets if a.resource_type == "afd_domain"}
        self.assertEqual(doms, {"www.example.com": "Standard", "enh.example.com": "Enhanced",
                                "old.example.com": "Custom:prime256v1+secp384r1",
                                "pq.example.com": "Custom:X25519MLKEM768+prime256v1",
                                "weird.example.com": "unknown"})
        eps = [a for a in assets if a.resource_type == "afd_endpoint"]
        self.assertEqual([(e.name, e.crypto[0].identifier) for e in eps], [("ep1-example.z01.azurefd.net", "Standard")])
        src = {a.name: a.attributes["kex_source"] for a in assets}
        self.assertEqual((src["www.example.com"], src["enh.example.com"], src["weird.example.com"]),
                         ("default", "explicit", "explicit"))
        self.assertTrue(all(a.crypto[0].kind == "azure.afd.kex_policy" for a in assets))

    def test_frontdoor_reads_lowercase_arm_ids(self):
        # ARM often returns ".../resourcegroups/.../providers/microsoft.cdn/..." in resource IDs
        lower_pid = f"/subscriptions/{S}/resourcegroups/rg-example/providers/microsoft.cdn/profiles/afd-example"
        profiles = F("afd_profiles")
        for p in profiles["value"]:
            if p["name"] == "afd-example":
                p["id"] = lower_pid
        self.runner.responses[REST + f"{SUB}/providers/Microsoft.Cdn/profiles?api-version=2024-02-01"] = profiles
        base = REST + "https://management.azure.com" + lower_pid
        self.runner.responses[base + "/customDomains?api-version=2026-10-01"] = F("afd_domains")
        self.runner.responses[base + "/afdEndpoints?api-version=2024-02-01"] = F("afd_endpoints")
        assets, ctx = self.collect("azure.frontdoor")
        self.assertEqual(len([a for a in assets if a.resource_type == "afd_domain"]), 5)
        self.assertIn(base + "/customDomains?api-version=2026-10-01", self.runner.calls)
        # the host itself must still be exactly management.azure.com
        for bad in ("https://MANAGEMENT.azure.com" + lower_pid + "/customDomains?api-version=1",
                    "https://management.azure.com.example.net" + lower_pid + "/customDomains?api-version=1",
                    "http://management.azure.com" + lower_pid + "/customDomains?api-version=1"):
            with self.assertRaises(NotAllowed):
                self.mod._rest_get(ScanContext("azure", SCOPE, self.runner, "x"), bad)

    def test_appgw_parses_fixture(self):
        assets, _ = self.collect("azure.appgw")
        self.assertEqual({a.name: a.crypto[0].identifier for a in assets},
                         {"agw-example/https-1": "AppGwSslPolicy20220101", "agw-default/h": "default"})

    def test_appservice_parses_fixture(self):
        assets, _ = self.collect("azure.appservice")
        self.assertEqual(len(assets), 1)
        self.assertEqual((assets[0].resource_type, assets[0].crypto[0].identifier, assets[0].attributes["min_tls"]),
                         ("app_service", "platform", "1.2"))

    def test_vpngw_parses_fixture(self):
        assets, _ = self.collect("azure.vpngw")
        self.assertEqual({a.name: [u.identifier for u in a.crypto] for a in assets},
                         {"conn-custom": ["DHGroup14"], "conn-default": ["default"]})  # ExpressRoute skipped

    def test_vpngw_pagination_follows_next_link_with_skiptoken(self):
        assets, _ = self.collect("azure.vpngw")
        self.assertIn(REST + f"{RG}/providers/Microsoft.Network/connections?api-version=2023-09-01&$skiptoken=abc%3D%3D",
                      self.runner.calls)
        self.assertEqual(len([c for c in self.runner.calls if "rg-example/providers/Microsoft.Network/connections" in c]), 2)
        self.assertEqual(sorted(a.name for a in assets), ["conn-custom", "conn-default"])  # page 2 ExpressRoute skipped

    def test_vpn_url_is_per_resource_group_only(self):
        ctx = ScanContext("azure", SCOPE, self.runner, "x")
        with self.assertRaises(NotAllowed):  # no subscription-level list exists in the ARM reference
            self.mod._rest_get(ctx, f"{SUB}/providers/Microsoft.Network/connections?api-version=2023-09-01")

    def test_unrecognized_frontdoor_tls_shape_is_not_hybrid(self):
        r = self.scan()
        weird = next(a for a in r.assets if a.name == "weird.example.com")
        self.assertEqual(weird.crypto[0].status, "unknown")
        self.assertIn("weird.example.com", {f.asset_name for f in r.findings})
        ident, src = self.mod._kex_identifier({"somethingElse": "x"})
        self.assertEqual((ident, src), ("Standard", "default"))
        for bad in ({"keyExchange": 5}, {"serverTlsGroupPolicy": "Custom"}, {"tlsGroups": {"x": 1}}):
            self.assertEqual(self.mod._kex_identifier(bad)[0], "unknown", bad)

    def test_vm_ssh_parses_fixture(self):
        assets, _ = self.collect("azure.vm_ssh")
        self.assertEqual(sorted((a.name, a.crypto[0].identifier, a.attributes["source"]) for a in assets),
                         [("key-ed", "ssh-ed25519", "sshkey_resource"), ("vm-linux", "ssh-rsa", "vm")])

    def test_cmk_parses_fixture(self):
        assets, _ = self.collect("azure.cmk")
        self.assertEqual(sorted((a.resource_type, a.name, a.crypto[0].identifier, a.crypto[0].kind) for a in assets),
                         [("disk_encryption_set", "des-example", "RSA", "azure.cmk.wrap"),
                          ("storage_account", "stcmk", "RSA", "azure.cmk.wrap")])

    # ---- end to end

    def scan(self):
        return run_scan(self.runner, [SCOPE])

    def test_classification_end_to_end(self):
        r = self.scan()
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual({c.status for n, c in cov.items() if n != "azure.keyvault_keys" and n != "azure.keyvault_certs"},
                         {"checked"})
        self.assertEqual(cov["azure.keyvault_keys"].status, "partial")
        self.assertEqual(cov["azure.keyvault_certs"].status, "partial")
        self.assertIn("vault-b", cov["azure.keyvault_certs"].reason)
        got = {(f.rule_id, f.asset_name): (f.category, f.fix_status, f.urgency) for f in r.findings}
        self.assertEqual(got[("azure-kv-key-signature", "vault-a/rsa-sign")], ("signing_keys", "no_fix_yet", "later"))
        self.assertEqual(got[("azure-kv-key-encryption", "vault-a/ec-wrap")], ("data_keys", "no_fix_yet", "urgent"))
        self.assertEqual(got[("azure-kv-cert", "vault-a/web-cert")], ("certificates", "no_fix_yet", "later"))
        self.assertEqual(got[("azure-afd-custom-kex", "old.example.com")], ("key_exchange", "fix_available", "urgent"))
        self.assertEqual(got[("azure-appgw-classical-kex", "agw-example/https-1")], ("key_exchange", "no_fix_yet", "urgent"))
        self.assertEqual(got[("azure-app-service-provider-managed", "app-example")][1], "unconfirmed")
        self.assertEqual(got[("azure-vpn-classical-dh", "conn-custom")][1], "unconfirmed")
        self.assertEqual(got[("azure-ssh-key", "vm-linux")], ("signing_keys", "no_fix_yet", "later"))
        self.assertEqual(got[("azure-cmk-rsa-wrap-storage", "stcmk")], ("data_keys", "no_fix_yet", "urgent"))
        self.assertEqual(got[("azure-cmk-rsa-wrap-disk", "des-example")][1], "no_fix_yet")
        # hybrid and safe uses make no findings
        names = {f.asset_name for f in r.findings}
        for quiet in ("vault-a/aes-key", "www.example.com", "enh.example.com", "pq.example.com", "ep1-example.z01.azurefd.net"):
            self.assertNotIn(quiet, names)
        status = {a.name: a.crypto[0].status for a in r.assets}
        self.assertEqual((status["vault-a/aes-key"], status["www.example.com"], status["pq.example.com"]),
                         ("safe", "hybrid", "hybrid"))
        self.assertTrue(all(f.verified for f in r.findings if f.fix_status != "unconfirmed"))

    def test_probe_not_enabled_is_not_applicable(self):
        self.runner.errors["azure group list"] = ("not_enabled", "MissingSubscriptionRegistration")
        check = check_scope(self.runner, SCOPE)
        self.assertTrue(check.signed_in)
        self.assertEqual(sorted(check.not_applicable), ["azure.frontdoor", "azure.vpngw"])
        self.runner.errors.pop("azure group list")
        self.runner.errors[REST + f"{SUB}/providers/Microsoft.Cdn/profiles?api-version=2024-02-01"] = \
            ("not_enabled", "MissingSubscriptionRegistration")
        r = self.scan()
        cov = {c.collector: c for c in r.coverage}
        self.assertEqual(cov["azure.frontdoor"].status, "not_applicable")

    def test_unlisted_identifier_is_unknown(self):
        for kind, ident in (("azure.afd.kex_policy", "SomethingNew"), ("azure.appgw.ssl_policy", "FuturePolicy"),
                            ("azure.keyvault.kty", "ML-DSA-65"), ("azure.vpn.dh", "NewGroup"),
                            ("azure.ssh.key_type", "ssh-mldsa65")):
            use = CryptoUse(function="signature", kind=kind, identifier=ident, evidence="x")
            classify.classify_use("azure", use)
            self.assertEqual(use.status, "unknown", kind)

    def test_operations_declared(self):
        self.scan()
        check_scope(self.runner, SCOPE)
        self.assertGreater(len(self.runner.calls), 15)
        for call in self.runner.calls:
            cloud, rest = call.split(" ", 1)
            check_allowed(cloud, rest.split(" "))  # raises NotAllowed if undeclared

    def test_rest_is_restricted_to_declared_urls(self):
        ctx = ScanContext("azure", SCOPE, self.runner, "x")
        for bad in (f"{SUB}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts?api-version=1",
                    "https://example.com/subscriptions/x", f"{SUB}/providers/Microsoft.Network/connections"):
            with self.assertRaises(NotAllowed):
                self.mod._rest_get(ctx, bad)
        with self.assertRaises(NotAllowed):  # not a GET
            check_allowed("azure", ["rest", "--method", "post", "--url", f"{SUB}/providers/Microsoft.Cdn/profiles?api-version=1"])
        with self.assertRaises(NotAllowed):  # secret reads are never declared
            check_allowed("azure", ["keyvault", "secret", "show", "--name", "x"])
        with self.assertRaises(NotAllowed):
            check_allowed("azure", ["webapp", "config", "appsettings", "list"])

    def test_no_secret_fields_kept(self):
        r = self.scan()
        dump = json.dumps([a.to_dict() for a in r.assets] + [f.to_dict() for f in r.findings])
        for sentinel in ("TAGVALUE-SENTINEL", "CERT-BODY-SENTINEL", "APPSETTING-SENTINEL", "PSK-SENTINEL",
                         "CUSTOMDATA-SENTINEL", "KEYMATERIAL-SENTINEL", "azureuser@example"):
            self.assertNotIn(sentinel, dump)

    # ---- adapter

    def test_adapter_scopes_and_identity(self):
        ad = registry.adapter("azure")
        self.runner.responses["azure account list"] = F("account_list")
        self.assertEqual([s.id for s in ad.list_scopes(self.runner)], [S])
        self.assertEqual([s.label for s in ad.default_scopes(self.runner)], ["Example subscription"])
        self.assertEqual([s.id for s in ad.resolve(self.runner, [S], [])], [S])
        role_key = f"azure role assignment list --assignee reader@example.com --subscription {S} --include-inherited --include-groups"
        self.runner.responses[role_key] = F("role_assignments_reader")
        ident = ad.identity(self.runner, SCOPE)
        self.assertEqual((ident.principal, ident.kind, ident.can_write), ("reader@example.com", "user", "unknown"))
        self.runner.responses[role_key] = F("role_assignments_owner")
        self.assertEqual(ad.identity(self.runner, SCOPE).can_write, "yes")
        del self.runner.responses[role_key]  # graph lookup failure
        self.assertEqual(ad.identity(self.runner, SCOPE).can_write, "unknown")

    def test_adapter_hints(self):
        ad = registry.adapter("azure")
        self.assertIn("az login", ad.sign_in_hint(None))
        self.assertIn("az login", ad.sign_in_hint(SCOPE))
        text = ad.grant_instructions(None, SCOPE, ["x"])
        self.assertIn("--role Reader", text)
        self.assertIn("Key Vault Reader", text)

    # ---- rules file

    def test_rules_file_obeys_verification_policy(self):
        d = data.load_cloud_file("azure")
        for e in d["algorithms"]:
            if e["status"] in ("hybrid", "safe"):
                self.assertTrue(e.get("sources"), e)
        for rule in d["rules"]:
            if rule["fix_status"] != "unconfirmed":
                self.assertTrue(rule.get("sources"), rule["id"])
            for s in rule.get("sources", []) + [x for e in d["algorithms"] for x in e.get("sources", [])]:
                self.assertEqual(s["verified"], "2026-12-03")
                self.assertTrue(s["url"].startswith("https://learn.microsoft.com/"))
            self.assertIn(rule["difficulty"], ("Easy", "Medium", "Hard"))
            self.assertIn(rule["outage"]["level"], ("", "Low", "Medium", "High"))


if __name__ == "__main__":
    unittest.main()
