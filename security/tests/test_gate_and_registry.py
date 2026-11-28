"""Gate decisions and registry validation. Run: python3 -m unittest discover -s security/tests"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import gate  # noqa: E402
import validate_registry as vr  # noqa: E402
import register_asset as ra  # noqa: E402

COMPLETE = {"outcome": "complete", "checks": [{"check_id": "web.tls", "status": "passed"}], "findings": []}


class GateTests(unittest.TestCase):
    def test_clean_complete_report_launches(self):
        self.assertEqual(gate.decide(COMPLETE)[0], "launch-ok")

    def test_low_finding_does_not_block(self):
        r = dict(COMPLETE, findings=[{"severity": "low", "rule_id": "header.missing.referrer-policy",
                                      "location": "GET /", "finding_id": "F-1"}])
        self.assertEqual(gate.decide(r)[0], "launch-ok")

    def test_medium_finding_blocks(self):
        r = dict(COMPLETE, findings=[{"severity": "medium", "rule_id": "header.missing.content-security-policy",
                                      "location": "GET /", "finding_id": "F-2"}])
        verdict, reasons = gate.decide(r)
        self.assertEqual(verdict, "block")
        self.assertIn("F-2", reasons[0])

    def test_partial_report_blocks(self):
        r = dict(COMPLETE, outcome="partial", checks=[{"check_id": "web.tls", "status": "failed"}])
        self.assertEqual(gate.decide(r)[0], "block")

    def test_rejected_run_blocks(self):
        self.assertEqual(gate.decide({"outcome": "rejected", "reason": "unknown asset"})[0], "block")


class RegistryValidationTests(unittest.TestCase):
    def test_active_asset_with_placeholders_is_a_problem(self):
        asset = {"status": "active", "approved_by": "REPLACE: x", "environments": {
            "staging": {"origin": "https://a.example.com", "paths": ["/"],
                        "deployment_id": "REPLACE: id", "remediation_owner": "team"}}}
        problems = []
        vr.check_asset("shop-web", asset, problems)
        self.assertTrue(any("placeholder deployment_id" in p for p in problems))
        self.assertTrue(any("approved_by" in p for p in problems))

    def test_draft_asset_with_placeholders_is_allowed(self):
        asset = {"status": "draft", "approved_by": "REPLACE: x", "environments": {
            "staging": {"origin": "https://a.example.com", "paths": ["/"],
                        "deployment_id": "REPLACE: id", "remediation_owner": "REPLACE: t"}}}
        problems = []
        vr.check_asset("shop-web", asset, problems)
        self.assertEqual(problems, [])

    def test_bad_origin_in_registry_is_a_problem(self):
        asset = {"status": "draft", "environments": {
            "staging": {"origin": "http://a.example.com", "paths": ["/"]}}}
        problems = []
        vr.check_asset("shop-web", asset, problems)
        self.assertTrue(problems)


if __name__ == "__main__":
    unittest.main()
