#!/usr/bin/env python3
"""Asset registration requests with ownership verification.

Any tester can submit a request. A request grants nothing by itself. Only the
security owner adds an approved entry to security/registry/asset-registry.json
(enforced by CODEOWNERS in review).

Commands:
  submit  Validate a request, write security/requests/<asset>-<env>.json and
          print the challenge file the owner must publish.
  verify  Fetch the challenge file from the origin (GET only, no redirects)
          and mark the request verified when the token matches.

Standard library only.
"""

import argparse
import http.client
import ipaddress
import json
import os
import re
import secrets
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

REQUEST_DIR = os.path.join(os.path.dirname(__file__), "..", "requests")
CHALLENGE_PREFIX = "/.well-known/security-review/"
ASSET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,39}$")
ENV_RE = re.compile(r"^[a-z][a-z0-9-]{1,19}$")
BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa")


class ValidationError(Exception):
    pass


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def validate_host(hostname):
    host = hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith(BLOCKED_HOST_SUFFIXES):
        raise ValidationError("internal host names are not accepted")
    if "." not in host:
        raise ValidationError("host must be a fully qualified domain name")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise ValidationError("IP addresses are not accepted; register a domain name")


def validate_request(req):
    for key in ("asset_id", "environment", "origin", "paths", "requester", "description"):
        if not req.get(key):
            raise ValidationError(f"missing field: {key}")
    if not ASSET_ID_RE.match(req["asset_id"]):
        raise ValidationError("asset_id: 3-40 chars, lowercase letters, digits and hyphens")
    if not ENV_RE.match(req["environment"]):
        raise ValidationError("environment: 2-20 chars, lowercase letters, digits and hyphens")

    parts = urlsplit(req["origin"])
    if parts.scheme != "https":
        raise ValidationError("origin must use https")
    if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ValidationError("origin must be https://host[:port] only")
    if parts.port is not None and not 1 <= parts.port <= 65535:
        raise ValidationError("origin port is invalid")
    validate_host(parts.hostname or "")

    paths = req["paths"]
    if not isinstance(paths, list) or not paths or len(paths) > 20:
        raise ValidationError("paths: list of 1 to 20 entries")
    for path in paths:
        if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
                or "://" in path or "\\" in path or any(ord(c) < 33 for c in path)):
            raise ValidationError(f"path is malformed: {path!r}")
    return parts


def cmd_submit(args):
    with open(args.request, encoding="utf-8") as fh:
        req = json.load(fh)
    parts = validate_request(req)
    token = secrets.token_urlsafe(24)
    record = {
        "asset_id": req["asset_id"],
        "environment": req["environment"],
        "origin": f"{parts.scheme}://{parts.hostname.lower()}" + (f":{parts.port}" if parts.port else ""),
        "paths": req["paths"],
        "deployment_id": req.get("deployment_id"),
        "requester": req["requester"],
        "description": req["description"],
        "challenge_token": token,
        "challenge_path": f"{CHALLENGE_PREFIX}{token}.txt",
        "status": "pending_verification",
        "submitted_at": utcnow(),
        "verified_at": None,
        "approval": "pending_security_owner",
    }
    os.makedirs(REQUEST_DIR, exist_ok=True)
    out = os.path.join(REQUEST_DIR, f"{record['asset_id']}-{record['environment']}.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2)
    print(f"request written: {os.path.normpath(out)}")
    print(f"publish the token as the body of: {record['origin']}{record['challenge_path']}")
    print("then run: verify --request " + os.path.normpath(out))
    return 0


def fetch_challenge(origin, challenge_path, timeout):
    parts = urlsplit(origin)
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout, context=context)
    try:
        conn.request("GET", challenge_path, headers={"User-Agent": "security-review-register/0.1",
                                                      "Accept": "text/plain"})
        resp = conn.getresponse()
        if resp.status != 200:
            return resp.status, None
        return resp.status, resp.read(256).decode("utf-8", errors="replace").strip()
    finally:
        conn.close()


def cmd_verify(args):
    with open(args.request, encoding="utf-8") as fh:
        record = json.load(fh)
    if record.get("status") == "verified":
        print("already verified")
        return 0
    try:
        status, body = fetch_challenge(record["origin"], record["challenge_path"], args.timeout)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        print(f"verification failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    if status != 200 or body != record["challenge_token"]:
        print(f"verification failed: HTTP {status}, token not found", file=sys.stderr)
        return 1
    record["status"] = "verified"
    record["verified_at"] = utcnow()
    with open(args.request, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2)
    print("ownership verified; waiting for security owner approval")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_submit = sub.add_parser("submit")
    p_submit.add_argument("--request", required=True, help="request JSON written by the requester")
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--request", required=True, help="request file written by submit")
    p_verify.add_argument("--timeout", type=int, default=10)
    args = parser.parse_args(argv)
    try:
        return cmd_submit(args) if args.cmd == "submit" else cmd_verify(args)
    except (ValidationError, OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
