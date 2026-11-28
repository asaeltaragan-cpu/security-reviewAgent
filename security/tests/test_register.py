"""Validation rules for asset requests. Run: python3 -m unittest discover -s security/tests"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import register_asset as ra  # noqa: E402

BASE = {
    "asset_id": "billing-portal",
    "environment": "staging",
    "origin": "https://staging.billing.example.com",
    "paths": ["/", "/login"],
    "requester": "billing team",
    "description": "customer billing site",
}


def req(**changes):
    r = copy.deepcopy(BASE)
    r.update(changes)
    return r


class RequestValidationTests(unittest.TestCase):
    def test_valid_request_accepted(self):
        ra.validate_request(req())

    def test_missing_field_rejected(self):
        r = req()
        del r["requester"]
        with self.assertRaises(ra.ValidationError):
            ra.validate_request(r)

    def test_bad_asset_id_rejected(self):
        for bad in ("A", "bad_name", "-leading", "x" * 41, "has space"):
            with self.subTest(asset_id=bad), self.assertRaises(ra.ValidationError):
                ra.validate_request(req(asset_id=bad))

    def test_http_origin_rejected(self):
        with self.assertRaises(ra.ValidationError):
            ra.validate_request(req(origin="http://staging.billing.example.com"))

    def test_origin_with_path_or_credentials_rejected(self):
        for origin in ("https://a.example.com/x", "https://u:p@a.example.com", "https://a.example.com?q=1"):
            with self.subTest(origin=origin), self.assertRaises(ra.ValidationError):
                ra.validate_request(req(origin=origin))

    def test_internal_targets_rejected(self):
        for origin in (
            "https://localhost",
            "https://127.0.0.1",
            "https://10.0.0.5",
            "https://[::1]",
            "https://intranet.internal",
            "https://printer.local",
            "https://singlelabel",
        ):
            with self.subTest(origin=origin), self.assertRaises(ra.ValidationError):
                ra.validate_request(req(origin=origin))

    def test_malformed_paths_rejected(self):
        for bad in ("//evil.example.org", "https://evil.example.org/", "/a b", "login", "\\x"):
            with self.subTest(path=bad), self.assertRaises(ra.ValidationError):
                ra.validate_request(req(paths=[bad]))

    def test_empty_or_oversized_path_list_rejected(self):
        with self.assertRaises(ra.ValidationError):
            ra.validate_request(req(paths=[]))
        with self.assertRaises(ra.ValidationError):
            ra.validate_request(req(paths=["/"] * 21))


if __name__ == "__main__":
    unittest.main()
