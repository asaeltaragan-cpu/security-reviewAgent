"""Passive response analysis. Run: python3 -m unittest discover -s security/tests"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import analyze  # noqa: E402

PROFILE = {"header_quality": {"hsts_min_max_age_seconds": 15552000}}
GOOD = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
}


def rules(headers, cookies=(), https=True):
    return {f["rule"] for f in analyze.analyze_response(headers, list(cookies), PROFILE, https)}


class HeaderQualityTests(unittest.TestCase):
    def test_good_headers_have_no_quality_findings(self):
        self.assertEqual(rules(GOOD), set())

    def test_short_hsts_flagged(self):
        h = dict(GOOD, **{"strict-transport-security": "max-age=300"})
        self.assertIn("hsts.short_max_age", rules(h))

    def test_hsts_without_max_age_flagged(self):
        h = dict(GOOD, **{"strict-transport-security": "includeSubDomains"})
        self.assertIn("hsts.short_max_age", rules(h))

    def test_csp_unsafe_inline_flagged_without_nonce(self):
        h = dict(GOOD, **{"content-security-policy": "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"})
        self.assertIn("csp.unsafe_inline", rules(h))

    def test_csp_unsafe_inline_ignored_with_nonce(self):
        h = dict(GOOD, **{"content-security-policy":
                          "script-src 'nonce-abc' 'unsafe-inline'; frame-ancestors 'none'"})
        self.assertNotIn("csp.unsafe_inline", rules(h))

    def test_csp_wildcard_and_eval_flagged(self):
        h = dict(GOOD, **{"content-security-policy": "script-src * 'unsafe-eval'; frame-ancestors 'none'"})
        self.assertTrue({"csp.wildcard_script_source", "csp.unsafe_eval"} <= rules(h))

    def test_missing_frame_protection_flagged(self):
        h = {"content-security-policy": "default-src 'self'"}
        self.assertIn("clickjacking.no_frame_protection", rules(h))

    def test_x_frame_options_satisfies_framing(self):
        h = dict(GOOD, **{"content-security-policy": "default-src 'self'", "x-frame-options": "DENY"})
        self.assertNotIn("clickjacking.no_frame_protection", rules(h))


class CorsTests(unittest.TestCase):
    def test_wildcard_with_credentials(self):
        h = dict(GOOD, **{"access-control-allow-origin": "*", "access-control-allow-credentials": "true"})
        self.assertIn("cors.wildcard_with_credentials", rules(h))

    def test_null_origin(self):
        self.assertIn("cors.null_origin", rules(dict(GOOD, **{"access-control-allow-origin": "null"})))

    def test_plain_wildcard_needs_human_validation(self):
        found = analyze.analyze_cors({"access-control-allow-origin": "*"})
        self.assertEqual(found[0]["rule"], "cors.wildcard_origin")
        self.assertTrue(found[0]["human"])

    def test_specific_origin_is_fine(self):
        self.assertEqual(analyze.analyze_cors({"access-control-allow-origin": "https://a.example.com"}), [])


class CookieTests(unittest.TestCase):
    def test_bare_session_cookie_flagged(self):
        r = rules(GOOD, ["sessionid=abc123"])
        self.assertTrue({"cookie.missing_secure", "cookie.missing_httponly", "cookie.missing_samesite"} <= r)

    def test_hardened_cookie_is_clean(self):
        self.assertEqual(rules(GOOD, ["sessionid=abc; Secure; HttpOnly; SameSite=Lax"]), set())

    def test_session_cookie_httponly_is_medium(self):
        f = [x for x in analyze.analyze_cookies(["sid=1; Secure; SameSite=Lax"], True)
             if x["rule"] == "cookie.missing_httponly"][0]
        self.assertEqual(f["severity"], "medium")

    def test_samesite_none_without_secure(self):
        self.assertIn("cookie.samesite_none_without_secure",
                      rules(GOOD, ["a=b; HttpOnly; SameSite=None"], https=False))

    def test_deleted_cookie_ignored(self):
        self.assertEqual(analyze.analyze_cookies(["old=; Max-Age=0"], True), [])

    def test_values_are_never_returned(self):
        found = analyze.analyze_response(GOOD, ["token=SECRETVALUE123"], PROFILE, True)
        self.assertNotIn("SECRETVALUE123", repr(found))
        self.assertEqual(analyze.cookie_names(["token=SECRETVALUE123"]), ["token"])


class DisclosureTests(unittest.TestCase):
    def test_x_powered_by_flagged_without_value(self):
        found = analyze.analyze_disclosure({"x-powered-by": "PHP/8.1.2"})
        self.assertEqual(found[0]["rule"], "info.x_powered_by")
        self.assertNotIn("8.1.2", repr(found))


if __name__ == "__main__":
    unittest.main()
