#!/usr/bin/env python3
"""Validate the asset registry and registration requests. Used by CI on every PR.

Rules:
- Every asset ID and environment follows the naming rules.
- Every origin passes the same checks as registration requests (https, public domain, no path).
- An asset with status "active" must have no REPLACE placeholders and a real approved_by.
- Registration request files must be valid and carry a known status.

Exit 0 when valid, 1 when any problem is found.
"""

import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
import register_asset as ra  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
REGISTRY = os.path.join(ROOT, "registry", "asset-registry.json")
REQUEST_GLOB = os.path.join(ROOT, "requests", "*.json")
VALID_ASSET_STATUS = {"active", "draft", "retired"}
VALID_REQUEST_STATUS = {"pending_verification", "verified"}


def check_asset(asset_id, asset, problems):
    if not ra.ASSET_ID_RE.match(asset_id):
        problems.append(f"{asset_id}: invalid asset ID")
    status = asset.get("status")
    if status not in VALID_ASSET_STATUS:
        problems.append(f"{asset_id}: unknown status {status!r}")
    for env_name, env in asset.get("environments", {}).items():
        if not ra.ENV_RE.match(env_name):
            problems.append(f"{asset_id}/{env_name}: invalid environment name")
        try:
            ra.validate_request({"asset_id": asset_id, "environment": env_name,
                                 "origin": env.get("origin", ""), "paths": env.get("paths", []),
                                 "requester": "registry", "description": "registry entry"})
        except ra.ValidationError as exc:
            problems.append(f"{asset_id}/{env_name}: {exc}")
        if status == "active":
            for key in ("deployment_id", "remediation_owner"):
                value = str(env.get(key, ""))
                if not value or value.startswith("REPLACE"):
                    problems.append(f"{asset_id}/{env_name}: active asset has placeholder {key}")
            if str(asset.get("approved_by", "")).startswith("REPLACE") or not asset.get("approved_by"):
                problems.append(f"{asset_id}: active asset has no real approved_by")


def check_request(path, problems):
    name = os.path.basename(path)
    try:
        with open(path, encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        problems.append(f"requests/{name}: unreadable ({type(exc).__name__})")
        return
    if record.get("status") not in VALID_REQUEST_STATUS:
        problems.append(f"requests/{name}: unknown status {record.get('status')!r}")
    if record.get("approval") == "approved":
        problems.append(f"requests/{name}: approval must be recorded in the registry, not in the request")


def main():
    problems = []
    with open(REGISTRY, encoding="utf-8") as fh:
        registry = json.load(fh)
    for asset_id, asset in registry.get("assets", {}).items():
        check_asset(asset_id, asset, problems)
    for path in sorted(glob.glob(REQUEST_GLOB)):
        if os.path.basename(path) != "EXAMPLE.json":
            check_request(path, problems)
    for p in problems:
        print(f"PROBLEM: {p}")
    print(f"registry check: {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
