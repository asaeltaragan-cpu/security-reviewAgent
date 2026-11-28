"""Run comparison and fix report. Run: python3 -m unittest discover -s security/tests"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import compare  # noqa: E402
import fix_report  # noqa: E402


def finding(fid, check, location, severity="medium", human=False):
    return {"finding_id": fid, "check_id": check, "rule_id": "r." + fid, "location": location,
            "severity": severity, "confidence": "high", "title": "T " + fid, "evidence_id": "E-1",
            "suggested_fix": "fix " + fid, "verification_step": "verify " + fid, "owner": "team-a",
            "requires_human_validation": human}


def report(run_id, findings, coverage=("/",), status="findings", version="0.2.0"):
    return {"run_id": run_id, "asset_id": "a", "environment": "staging", "outcome": "complete",
            "workflow_version": version, "profile": {"profile_id": "web-baseline", "version": version},
            "scope": {"origin": "https://a.example.com", "paths": list(coverage)},
            "checks": [{"check_id": "web.security_headers", "status": status, "reason": None,
                        "coverage": list(coverage)},
                       {"check_id": "web.tls", "status": "passed", "reason": None,
                        "coverage": ["https://a.example.com"]}],
            "findings": findings}


F1 = finding("F-1", "web.security_headers", "GET /")
F2 = finding("F-2", "web.security_headers", "GET /login")


class CompareTests(unittest.TestCase):
    def test_fixed_when_check_covered_location_and_not_reproduced(self):
        prev = report("r1", [F1])
        cur = report("r2", [], status="passed")
        self.assertEqual(compare.compare(prev, cur)["fixed"], ["F-1"])

    def test_still_open_when_reproduced(self):
        prev, cur = report("r1", [F1]), report("r2", [F1])
        self.assertEqual(compare.compare(prev, cur)["still_open"], ["F-1"])

    def test_unverified_when_location_not_covered(self):
        prev = report("r1", [F2], coverage=("/", "/login"))
        cur = report("r2", [], coverage=("/",), status="passed")
        out = compare.compare(prev, cur)
        self.assertEqual(out["fixed"], [])
        self.assertEqual(out["unverified"][0]["finding_id"], "F-2")

    def test_unverified_when_check_skipped(self):
        prev = report("r1", [F1])
        cur = report("r2", [], status="skipped")
        self.assertEqual(len(compare.compare(prev, cur)["unverified"]), 1)

    def test_new_findings_listed(self):
        out = compare.compare(report("r1", []), report("r2", [F1]))
        self.assertEqual(out["new"], ["F-1"])

    def test_version_change_is_a_coverage_break(self):
        prev = report("r1", [F1], version="0.1.0")
        cur = report("r2", [], status="passed", version="0.2.0")
        out = compare.compare(prev, cur)
        self.assertTrue(out["coverage_break"])
        self.assertEqual(out["fixed"], [])
        self.assertEqual(len(out["unverified"]), 1)

    def test_approved_mapping_allows_fixed(self):
        prev = report("r1", [F1], version="0.1.0")
        cur = report("r2", [], status="passed", version="0.2.0")
        self.assertEqual(compare.compare(prev, cur, approve_mapping=True)["fixed"], ["F-1"])

    def test_different_asset_or_environment_rejected(self):
        other = report("r2", [])
        other["environment"] = "production"
        with self.assertRaises(ValueError):
            compare.compare(report("r1", []), other)

    def test_tls_finding_matched_by_origin(self):
        tls = finding("F-T", "web.tls", "https://a.example.com")
        out = compare.compare(report("r1", [tls]), report("r2", []))
        self.assertEqual(out["fixed"], ["F-T"])


class FixReportTests(unittest.TestCase):
    def test_blocking_findings_listed_first_with_block_verdict(self):
        r = report("r1", [finding("F-9", "web.security_headers", "GET /", "low"),
                          finding("F-8", "web.security_headers", "GET /", "high")])
        md = fix_report.render(r)
        self.assertIn("Verdict: **BLOCK**", md)
        self.assertLess(md.index("Fix before launch"), md.index("Fix soon"))
        self.assertIn("F-8", md.split("Fix soon")[0])

    def test_clean_report_launches(self):
        md = fix_report.render(report("r1", [], status="passed"))
        self.assertIn("LAUNCH OK", md)

    def test_human_validation_items_are_separate_and_do_not_block(self):
        r = report("r1", [finding("F-H", "web.server_header", "GET /", "medium", human=True)])
        md = fix_report.render(r)
        self.assertIn("LAUNCH OK", md)
        self.assertIn("Needs human validation", md)

    def test_coverage_gap_is_reported_and_blocks(self):
        r = report("r1", [], status="failed")
        r["outcome"] = "partial"
        r["checks"][0]["reason"] = "no response"
        md = fix_report.render(r)
        self.assertIn("BLOCK", md)
        self.assertIn("Coverage gaps", md)
        self.assertIn("unverified, not that it is safe", md)

    def test_comparison_section_included(self):
        cmp = compare.compare(report("r1", [F1]), report("r2", [], status="passed"))
        md = fix_report.render(report("r2", [], status="passed"), cmp)
        self.assertIn("Fixed (verified by a comparable check): 1", md)

    def test_rejected_run_blocks(self):
        md = fix_report.render({"outcome": "rejected", "reason": "unknown asset"})
        self.assertIn("BLOCK", md)


if __name__ == "__main__":
    unittest.main()
