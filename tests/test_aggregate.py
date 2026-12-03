import unittest

from tests.core_fixture import RULES, install
from tests.helpers import FakeRunner, TempRules
from pqcscan import registry
from pqcscan.aggregate import summarize
from pqcscan.engine import run_scan
from pqcscan.preflight import Scope

SCOPE = Scope(cloud="aws", id="123", label="test", regions=["r1"])


class AggregateTests(unittest.TestCase):
    def setUp(self):
        self._iso = registry.isolated()
        self._iso.__enter__()
        responses, errors = install()
        with TempRules(RULES):
            self.result = run_scan(FakeRunner(responses, errors), [SCOPE])
            self.summary = summarize(self.result, [SCOPE])

    def tearDown(self):
        self._iso.__exit__(None, None, None)

    def test_rows_by_category_and_cloud(self):
        rows = self.summary["rows"]
        self.assertEqual(rows["key_exchange"]["aws"], 2)
        self.assertEqual(rows["certificates"]["total"], 1)
        self.assertEqual(rows["key_exchange"]["gcp"], 0)

    def test_safe_row_counts_assets_all_safe_or_hybrid(self):
        self.assertEqual(self.summary["rows"]["safe"]["aws"], 1)

    def test_effort_sums_fix_available_only(self):
        self.assertEqual(self.summary["effort_hours"], (2.0, 4.0))

    def test_start_here_orders_urgent_easy_first(self):
        self.assertEqual([g["rule_id"] for g in self.summary["start_here"]], ["t-lb"])

    def test_fix_status_counts(self):
        self.assertEqual(self.summary["fix_status_counts"]["no_fix_yet"], 1)
        self.assertEqual(self.summary["fix_status_counts"]["fix_available"], 2)


if __name__ == "__main__":
    unittest.main()
