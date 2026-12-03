"""Curves on the NSA inventory list: every spelling the clouds use must map to the right curve, and only
vulnerable uses on a listed curve are flagged."""
import unittest

from pqcscan import classify, data, rules
from pqcscan.aggregate import summarize
from pqcscan.engine import ScanResult
from pqcscan.model import Asset, CryptoUse
from pqcscan.preflight import Scope
from pqcscan.render import render_report, render_summary

CASES = [
    # (cloud, kind, identifier, expected curve)
    ("aws", "aws.kms.key_spec", "ECC_NIST_P256", "P-256"),
    ("aws", "aws.kms.key_spec", "ECC_NIST_P384", "P-384"),
    ("aws", "aws.kms.key_spec", "ECC_NIST_P521", "P-521"),
    ("aws", "aws.kms.key_spec", "ECC_SECG_P256K1", "secp256k1"),
    ("aws", "aws.kms.key_spec", "RSA_2048", ""),
    ("aws", "aws.kms.key_spec", "SYMMETRIC_DEFAULT", ""),
    ("aws", "aws.acm.key_algorithm", "EC-prime256v1", "P-256"),
    ("aws", "aws.acm.key_algorithm", "EC_prime256v1", "P-256"),
    ("aws", "aws.acm.key_algorithm", "EC-secp384r1", "P-384"),
    ("aws", "aws.acm.key_algorithm", "RSA-2048", ""),
    ("aws", "aws.transfer.host_key", "ecdsa-sha2-nistp256", "P-256"),
    ("aws", "aws.transfer.host_key", "ssh-ed25519", "Curve25519"),
    ("aws", "aws.transfer.host_key", "ssh-rsa", ""),
    ("aws", "aws.ec2.key_type", "ed25519", "Curve25519"),
    ("aws", "aws.ec2.key_type", "rsa", ""),
    ("aws", "aws.vpn.ike_groups", "dh:14,19", "P-256"),
    ("aws", "aws.vpn.ike_groups", "dh:19", "P-256"),
    ("aws", "aws.vpn.ike_groups", "dh:14,20", ""),
    ("aws", "aws.vpn.ike_groups", "dh:2,14", ""),
    ("aws", "aws.vpn.ike_groups", "dh:14,24", "deprecated DH group"),
    ("aws", "aws.vpn.ike_groups", "dh:22", "deprecated DH group"),
    ("azure", "azure.vpn.dh", "DHGroup24", "deprecated DH group"),
    ("aws", "aws.rds.ca", "rds-ca-ecc384-g1", "P-384"),
    ("aws", "aws.rds.ca", "rds-ca-rsa2048-g1", ""),
    ("gcp", "gcp.kms.algorithm", "EC_SIGN_P256_SHA256", "P-256"),
    ("gcp", "gcp.kms.algorithm", "EC_SIGN_P384_SHA384", "P-384"),
    ("gcp", "gcp.kms.algorithm", "EC_SIGN_SECP256K1_SHA256", "secp256k1"),
    ("gcp", "gcp.kms.algorithm", "EC_SIGN_ED25519", "Curve25519"),
    ("gcp", "gcp.kms.algorithm", "RSA_SIGN_PSS_2048_SHA256", ""),
    ("gcp", "gcp.kms.algorithm", "RSA_DECRYPT_OAEP_2048_SHA256", ""),
    ("gcp", "gcp.kms.algorithm", "RSA_SIGN_PKCS1_4096_SHA256", ""),
    ("gcp", "gcp.ssh.key_type", "ecdsa-sha2-nistp256", "P-256"),
    ("gcp", "gcp.ssh.key_type", "ssh-ed25519", "Curve25519"),
    ("gcp", "gcp.ssh.key_type", "sk-ssh-ed25519@openssh.com", "Curve25519"),
    ("gcp", "gcp.iam.key_algorithm", "KEY_ALG_RSA_2048", ""),
    ("azure", "azure.keyvault.kty", "EC-P-256", "P-256"),
    ("azure", "azure.keyvault.kty", "EC-HSM-P-256", "P-256"),
    ("azure", "azure.keyvault.kty", "EC-P-256K", "secp256k1"),
    ("azure", "azure.keyvault.kty", "EC-P-384", "P-384"),
    ("azure", "azure.keyvault.kty", "RSA-2048", ""),
    ("azure", "azure.keyvault.cert_kty", "EC-P-256", "P-256"),
    ("azure", "azure.ssh.key_type", "ssh-ed25519", "Curve25519"),
    ("azure", "azure.vpn.dh", "ECP256", "P-256"),
    ("azure", "azure.vpn.dh", "ECP384", "P-384"),
    ("azure", "azure.vpn.dh", "DHGroup14", ""),
    ("azure", "azure.afd.kex_policy", "Custom:prime256v1+secp384r1", "P-256"),
]


def classified(cloud, kind, identifier, function="signature"):
    a = Asset(cloud=cloud, scope="s1", region="r", service="svc", resource_type="t", name="n", native_id=identifier)
    a.crypto.append(CryptoUse(function=function, kind=kind, identifier=identifier, evidence="e"))
    classify.classify_asset(a)
    return a


class WatchlistTests(unittest.TestCase):
    def setUp(self):
        data.set_rules_dir(None)
        classify.reset()

    def test_every_spelling_maps_to_its_curve(self):
        for cloud, kind, identifier, curve in CASES:
            with self.subTest(identifier=identifier):
                self.assertEqual(classified(cloud, kind, identifier).crypto[0].curve, curve)

    def test_only_vulnerable_uses_on_listed_curves_are_flagged(self):
        flagged = lambda *a: [f.flag for f in rules.evaluate([classified(*a)])]
        self.assertEqual(flagged("aws", "aws.kms.key_spec", "ECC_NIST_P256"), ["NSA: inventory now"])
        self.assertEqual(flagged("gcp", "gcp.ssh.key_type", "ssh-ed25519"), ["NSA: inventory now"])
        self.assertEqual(flagged("azure", "azure.keyvault.kty", "EC-P-256K"), ["NSA: inventory now"])
        self.assertEqual(flagged("aws", "aws.kms.key_spec", "ECC_NIST_P384"), [""])   # P-384 is not on the list
        self.assertEqual(flagged("aws", "aws.kms.key_spec", "RSA_2048"), [""])
        # a hybrid Front Door policy that includes X25519MLKEM768 is not a finding at all
        self.assertEqual(flagged("azure", "azure.afd.kex_policy", "Custom:X25519MLKEM768+prime256v1", ), [])

    def test_summary_and_report_show_the_flag(self):
        assets = [classified("aws", "aws.kms.key_spec", "ECC_NIST_P256"),
                  classified("gcp", "gcp.ssh.key_type", "ssh-ed25519"),
                  classified("aws", "aws.kms.key_spec", "RSA_2048")]
        result = ScanResult(assets=assets, findings=rules.evaluate(assets), coverage=[])
        summary = summarize(result, [Scope(cloud="aws", id="s1", label="s1"), Scope(cloud="gcp", id="s1", label="s1")])
        self.assertEqual((summary["flagged"]["aws"], summary["flagged"]["gcp"], summary["flagged"]["total"]), (1, 1, 2))
        self.assertEqual(summary["flagged_curves"], {"Curve25519": 1, "P-256": 1})
        meta = {"date": "d", "mode": "summary", "version": "v"}
        md = render_summary(summary, meta)
        self.assertIn("| **On the NSA's inventory list (December 2026 advisory)** | | | | |", md)
        self.assertIn("P-256, Curve25519, secp256k1 or a deprecated DH group (also counted below) | 1 | 1 | 0 | 2 |", md)
        self.assertIn("It does not say any algorithm is broken.", md)
        self.assertNotIn("broken or", md)
        self.assertIn("**Not counted in that row, but likely on the same curves:** 0 endpoints", md)
        report = render_report(result, summary, meta)
        self.assertIn("**NSA: inventory now (P-256)**", report)
        self.assertIn("**NSA: inventory now (Curve25519)**", report)

    def test_unread_certificates_and_classical_endpoints_are_called_out(self):
        assets = [classified("gcp", "gcp.compute.ssl_cert", "x509"),
                  classified("gcp", "gcp.certmanager.cert", "x509"),
                  classified("aws", "aws.elb.ssl_policy", "ELBSecurityPolicy-2016-08", "key_exchange")]
        result = ScanResult(assets=assets, findings=rules.evaluate(assets), coverage=[])
        summary = summarize(result, [Scope(cloud="gcp", id="s1", label="s1")])
        self.assertEqual(summary["flagged"]["total"], 0)
        self.assertEqual(summary["curve_unread"], {"key_exchange": 1, "certificates": 2})
        md = render_summary(summary, {"date": "d", "mode": "summary", "version": "v"})
        self.assertIn("1 endpoints with classical key exchange", md)
        self.assertIn("2 certificates whose key type the scan doesn't read", md)

    def test_every_flag_cites_sources_and_says_nothing_is_broken(self):
        for flag in data.load_watchlist()["flags"]:
            self.assertTrue(flag["sources"])
            self.assertTrue(all(s.get("verified") for s in flag["sources"]))  # read directly, not via reports
            self.assertIn("does not say any algorithm is broken", flag["reason"])


if __name__ == "__main__":
    unittest.main()
