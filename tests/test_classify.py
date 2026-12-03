import unittest

from tests.helpers import TempRules
from pqcscan.classify import classify_use
from pqcscan.model import CryptoUse

SRC = [{"url": "https://docs.example/official", "verified": "2026-12-03"}]
RULES = {"aws": {"cloud": "aws", "rules_version": "t", "rules": [], "algorithms": [
    {"kind": "aws.kms.key_spec", "pattern": "^RSA_(\\d+)$", "family": "RSA", "status": "vulnerable"},
    {"kind": "aws.kms.key_spec", "pattern": "^ML_DSA_(\\d+)$", "family": "ML-DSA", "status": "safe", "sources": SRC},
    {"kind": "aws.kms.key_spec", "pattern": "^SYMMETRIC_DEFAULT$", "family": "AES", "status": "safe"},
]}}


def use(identifier):
    return CryptoUse(function="signature", kind="aws.kms.key_spec", identifier=identifier, evidence="KeySpec")


class ClassifyTests(unittest.TestCase):
    def test_regex_parameter(self):
        with TempRules(RULES):
            u = use("RSA_2048")
            classify_use("aws", u)
        self.assertEqual((u.family, u.parameter, u.status), ("RSA", "2048", "vulnerable"))

    def test_verified_safe(self):
        with TempRules(RULES):
            u = use("ML_DSA_65")
            classify_use("aws", u)
        self.assertEqual(u.status, "safe")

    def test_unlisted_identifier_is_unknown(self):
        with TempRules(RULES):
            u = use("BRAND_NEW_SPEC")
            classify_use("aws", u)
        self.assertEqual(u.status, "unknown")

    def test_safe_without_sources_downgraded_to_unknown(self):
        with TempRules(RULES):
            u = use("SYMMETRIC_DEFAULT")
            classify_use("aws", u)
        self.assertEqual(u.status, "unknown")


if __name__ == "__main__":
    unittest.main()
