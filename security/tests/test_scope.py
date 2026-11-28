"""Scope rules must reject before any request is sent. Run: python3 -m unittest discover -s security/tests"""

import copy
import os
import sys
import unittest
from urllib.parse import urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import web_check  # noqa: E402

REGISTRY = {
    "assets": {
        "example-web": {
            "status": "active",
            "environments": {
                "staging": {
                    "origin": "https://staging.example-web.test",
                    "paths": ["/", "/login"],
                    "deployment_id": "dep-1",
                }
            },
        },
        "retired-app": {"status": "retired", "environments": {}},
    }
}
PROFILE = {"allow_http": False}


def scope(registry=REGISTRY, profile=PROFILE, asset="example-web", env="staging", deployment=None):
    return web_check.validate_scope(registry, profile, asset, env, deployment)


class ScopeTests(unittest.TestCase):
    def test_valid_asset_is_accepted(self):
        origin, parts, paths, _ = scope()
        self.assertEqual(origin, "https://staging.example-web.test")
        self.assertEqual(paths, ["/", "/login"])

    def test_unknown_asset_rejected(self):
        with self.assertRaises(web_check.RejectError):
            scope(asset="not-registered")

    def test_inactive_asset_rejected(self):
        with self.assertRaises(web_check.RejectError):
            scope(asset="retired-app", env="staging")

    def test_unregistered_environment_rejected(self):
        with self.assertRaises(web_check.RejectError):
            scope(env="production")

    def test_deployment_mismatch_rejected(self):
        with self.assertRaises(web_check.RejectError):
            scope(deployment="dep-other")

    def test_matching_deployment_accepted(self):
        scope(deployment="dep-1")

    def test_http_origin_rejected_when_profile_requires_https(self):
        reg = copy.deepcopy(REGISTRY)
        reg["assets"]["example-web"]["environments"]["staging"]["origin"] = "http://staging.example-web.test"
        with self.assertRaises(web_check.RejectError):
            scope(registry=reg)

    def test_origin_with_path_or_credentials_rejected(self):
        for origin in ("https://host.example/extra", "https://user:pw@host.example", "https://host.example?x=1"):
            reg = copy.deepcopy(REGISTRY)
            reg["assets"]["example-web"]["environments"]["staging"]["origin"] = origin
            with self.subTest(origin=origin), self.assertRaises(web_check.RejectError):
                scope(registry=reg)

    def test_malformed_paths_rejected(self):
        for bad in ("//evil.example.org", "https://evil.example.org/", "/a b", "\\x", "login"):
            reg = copy.deepcopy(REGISTRY)
            reg["assets"]["example-web"]["environments"]["staging"]["paths"] = [bad]
            with self.subTest(path=bad), self.assertRaises(web_check.RejectError):
                scope(registry=reg)


class RedirectClassificationTests(unittest.TestCase):
    def setUp(self):
        self.parts = urlsplit("https://staging.example-web.test")
        self.origin = "https://staging.example-web.test"

    def test_relative_redirect_is_in_scope(self):
        _, in_scope = web_check.location_scope("/home", self.origin, self.parts)
        self.assertTrue(in_scope)

    def test_same_origin_absolute_redirect_is_in_scope(self):
        _, in_scope = web_check.location_scope("https://staging.example-web.test/x", self.origin, self.parts)
        self.assertTrue(in_scope)

    def test_other_host_redirect_is_out_of_scope(self):
        _, in_scope = web_check.location_scope("https://evil.example.org/phish", self.origin, self.parts)
        self.assertFalse(in_scope)

    def test_protocol_relative_redirect_is_out_of_scope(self):
        _, in_scope = web_check.location_scope("//evil.example.org/x", self.origin, self.parts)
        self.assertFalse(in_scope)

    def test_downgrade_to_http_is_out_of_scope(self):
        _, in_scope = web_check.location_scope("http://staging.example-web.test/", self.origin, self.parts)
        self.assertFalse(in_scope)


if __name__ == "__main__":
    unittest.main()
