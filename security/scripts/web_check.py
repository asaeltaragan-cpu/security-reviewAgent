#!/usr/bin/env python3
"""Fixed web configuration check for registry-approved origins.

Implements the "Check web configuration" contract in docs/SPEC.md (SR-01 to SR-04).

Rules enforced by this script:
- Targets come only from the asset registry. No URL or path can be passed in.
- Only GET requests to registered paths. No redirects are followed; the
  Location header is recorded and compared with the approved origin.
- Response bodies are never read or stored. Evidence keeps header names and
  status codes, never header values except the Server version signal.
- Standard library only.

Exit codes: 0 report written (may be partial), 2 request rejected before any
network call, 1 internal error.
"""

import argparse
import hashlib
import http.client
import json
import re
import socket
import ssl
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

sys.path.insert(0, __import__("os").path.dirname(__file__))
import analyze  # noqa: E402

WORKFLOW_VERSION = "0.2.0"
USER_AGENT = "security-review-web-check/0.1"
ANALYSIS_CHECKS = ["web.header_quality", "web.cookies", "web.cors"]
REQUIRED_CHECKS = ["web.tls", "web.http_response", "web.security_headers", "web.server_header"] + ANALYSIS_CHECKS
SEVERITY_BY_HEADER = {
    "strict-transport-security": "medium",
    "content-security-policy": "medium",
    "x-content-type-options": "low",
    "referrer-policy": "low",
}
SERVER_VERSION_RE = re.compile(r"\d+\.\d+")


class RejectError(Exception):
    """Request is outside the registry scope. Nothing is sent to the target."""


def utcnow():
    return datetime.now(timezone.utc)


def stable_id(prefix, *parts):
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()
    return f"{prefix}-{digest[:16]}"


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def validate_scope(registry, profile, asset_id, env_name, deployment_id):
    asset = registry.get("assets", {}).get(asset_id)
    if asset is None:
        raise RejectError(f"unknown asset: {asset_id}")
    if asset.get("status") != "active":
        raise RejectError("asset is not active in the registry")

    env = asset.get("environments", {}).get(env_name)
    if env is None:
        raise RejectError(f"environment '{env_name}' is not registered for this asset")

    if deployment_id and deployment_id != env.get("deployment_id"):
        raise RejectError("deployment_id does not match the registry record")

    origin = env.get("origin", "")
    parts = urlsplit(origin)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise RejectError("registered origin is malformed")
    if parts.scheme == "http" and not profile.get("allow_http", False):
        raise RejectError("registered origin uses http but the profile requires https")
    if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise RejectError("registered origin must be scheme://host[:port] only")

    paths = env.get("paths", [])
    if not paths:
        raise RejectError("no paths are registered for this environment")
    for path in paths:
        if (not path.startswith("/") or path.startswith("//") or "://" in path
                or "\\" in path or any(ord(c) < 33 for c in path)):
            raise RejectError(f"registered path is malformed: {path!r}")

    return origin, parts, paths, env


def origin_key(parts):
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return f"{parts.scheme}://{parts.hostname.lower()}:{port}"


def check_tls(parts, profile, ca_file, timeout):
    """Returns (result, findings, evidence). Verification is never disabled."""
    host = parts.hostname
    port = parts.port or 443
    context = ssl.create_default_context()
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    evidence = []
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        msg = (exc.verify_message or str(exc))[:200]
        ev_id = stable_id("E", "tls", host, msg)
        evidence.append({"evidence_id": ev_id, "kind": "tls-handshake", "verified": False,
                         "verify_message": msg})
        return ({"status": "findings", "reason": None}, [("tls.chain_invalid", "high", "high",
                 "TLS certificate chain could not be verified", ev_id,
                 "Install a certificate issued by a trusted CA for this hostname, with the full chain.",
                 "Re-run web_check.py; the tls.chain_invalid finding must be absent.", False)], evidence)
    except (ssl.SSLError, OSError) as exc:
        return ({"status": "failed", "reason": f"TLS connection failed: {type(exc).__name__}"}, [], [])

    not_after = ssl.cert_time_to_seconds(cert["notAfter"])
    days_left = int((not_after - time.time()) // 86400)
    ev_id = stable_id("E", "tls", host, cert["notAfter"])
    evidence.append({"evidence_id": ev_id, "kind": "tls-handshake", "verified": True,
                     "days_remaining": days_left})
    min_days = profile.get("tls", {}).get("min_days_remaining", 14)
    if days_left < min_days:
        return ({"status": "findings", "reason": None}, [("tls.expiring", "medium", "high",
                 f"TLS certificate expires in {days_left} days (minimum {min_days})", ev_id,
                 "Renew the certificate and confirm automated renewal.",
                 "Re-run web_check.py; days remaining must exceed the profile minimum.", False)], evidence)
    return ({"status": "passed", "reason": None}, [], evidence)


def fetch_headers(parts, path, timeout, ca_file):
    """One GET. Reads the status line and headers only. Never follows redirects."""
    host = parts.hostname
    port = parts.port
    if parts.scheme == "https":
        context = ssl.create_default_context()
        if ca_file:
            context.load_verify_locations(cafile=ca_file)
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        cookies = resp.msg.get_all("Set-Cookie") or []
        return resp.status, headers, cookies
    finally:
        conn.close()


def location_scope(location, origin_str, parts):
    """Classify a redirect target without following it."""
    if not location:
        return None, False
    target = urlsplit(location)
    if not target.scheme and not target.netloc:
        return location, True  # relative to the same origin
    try:
        target_origin = origin_key(target)
    except (ValueError, TypeError):
        return location, False
    return target_origin, target_origin == origin_key(parts)


def run(args):
    started = utcnow()
    deadline = time.monotonic() + args.deadline_seconds
    registry = load_json(args.registry)
    profile = load_json(args.profile)
    run_id = args.run_id or str(uuid.uuid4())

    try:
        origin, parts, paths, env = validate_scope(registry, profile, args.asset, args.env,
                                                   args.deployment_id)
    except RejectError as exc:
        return None, {"run_id": run_id, "outcome": "rejected", "reason": str(exc),
                      "asset_id": args.asset, "environment": args.env,
                      "workflow_version": WORKFLOW_VERSION}

    timeout = profile.get("timeouts_seconds", {}).get("read", 10)
    findings, evidence, redirects = [], [], []
    checks = {c: {"status": "passed", "reason": None, "evidence_ids": [], "coverage": []}
              for c in REQUIRED_CHECKS}

    def add_finding(check_id, rule, location, severity, confidence, title, ev_id, fix, verify, human):
        findings.append({
            "finding_id": stable_id("F", args.asset, args.env, check_id, rule, location),
            "check_id": check_id, "rule_id": rule, "location": location,
            "severity": severity, "confidence": confidence, "title": title,
            "evidence_id": ev_id, "suggested_fix": fix, "verification_step": verify,
            "owner": env.get("remediation_owner", "unassigned"),
            "requires_human_validation": human,
        })
        checks[check_id]["evidence_ids"].append(ev_id)

    # TLS
    if parts.scheme == "https":
        tls_result, tls_findings, tls_evidence = check_tls(parts, profile, args.ca_file, timeout)
        checks["web.tls"].update(status=tls_result["status"], reason=tls_result["reason"])
        evidence.extend(tls_evidence)
        for rule, sev, conf, title, ev_id, fix, verify, human in tls_findings:
            add_finding("web.tls", rule, origin, sev, conf, title, ev_id, fix, verify, human)
        checks["web.tls"]["coverage"] = [origin]
    else:
        checks["web.tls"].update(status="skipped", reason="origin uses http; TLS not applicable")

    # Paths
    required_by_path = profile.get("required_headers", {}).get("by_path", {})
    default_required = profile.get("required_headers", {}).get("default", [])
    incomplete_http, incomplete_headers = [], []

    for path in paths:
        location_label = f"GET {path}"
        if time.monotonic() > deadline:
            for c in ("web.http_response", "web.security_headers", "web.server_header", *ANALYSIS_CHECKS):
                checks[c]["status"] = "failed"
                checks[c]["reason"] = "run deadline reached before this path was requested"
            incomplete_http.append(path)
            continue
        try:
            status, headers, cookies = fetch_headers(parts, path, timeout, args.ca_file)
        except (OSError, http.client.HTTPException) as exc:
            incomplete_http.append(f"{path} ({type(exc).__name__})")
            incomplete_headers.append(path)
            continue

        ev_id = stable_id("E", "http", args.asset, args.env, path, status)
        present = sorted(headers.keys())
        evidence.append({"evidence_id": ev_id, "kind": "http-response", "path": path,
                         "status": status, "header_names": present,
                         "cookie_names": analyze.cookie_names(cookies)})
        checks["web.http_response"]["evidence_ids"].append(ev_id)
        checks["web.http_response"]["coverage"].append(path)

        if status >= 500:
            add_finding("web.http_response", "http.status_5xx", location_label, "medium", "high",
                        f"{path} returned HTTP {status}", ev_id,
                        "Investigate server errors on this path before the audit is repeated.",
                        "Re-run; the response for this path must be below 500.", False)

        redirect_outside = False
        if 300 <= status < 400:
            target, in_scope = location_scope(headers.get("location"), origin, parts)
            redirects.append({"path": path, "status": status,
                              "location_target": target, "in_scope": in_scope})
            if not in_scope:
                redirect_outside = True
                incomplete_headers.append(path)
                checks["web.security_headers"]["status"] = "failed"
                checks["web.security_headers"]["reason"] = (
                    f"{path} redirects outside the approved origin; destination not followed")
                continue

        if redirect_outside:
            continue

        required = required_by_path.get(path, default_required)
        for header in required:
            if header not in headers:
                add_finding("web.security_headers", f"header.missing.{header}", location_label,
                            SEVERITY_BY_HEADER.get(header, "low"), "high",
                            f"Required header '{header}' is absent", ev_id,
                            f"Send '{header}' on responses for {path}, using the configured value.",
                            f"Re-run; '{header}' must be present on GET {path}.", False)
        checks["web.security_headers"]["coverage"].append(path)

        server = headers.get("server", "")
        if SERVER_VERSION_RE.search(server):
            add_finding("web.server_header", "info.server_version_from_header", location_label,
                        "info", "low",
                        "Server header exposes a version; validate against deployed inventory",
                        ev_id,
                        "Remove version details from the Server header if not needed.",
                        "Compare the reported version with the deployed inventory; re-run after change.",
                        True)
        checks["web.server_header"]["coverage"].append(path)

        for item in analyze.analyze_response(headers, cookies, profile, parts.scheme == "https"):
            where = f"{location_label} {item['suffix']}" if item["suffix"] else location_label
            add_finding(item["check_id"], item["rule"], where, item["severity"], item["confidence"],
                        item["title"], ev_id, item["fix"], item["verify"], item["human"])
        for name in ANALYSIS_CHECKS:
            checks[name]["coverage"].append(path)

    if incomplete_http:
        checks["web.http_response"]["status"] = "failed"
        checks["web.http_response"]["reason"] = "no response for: " + ", ".join(incomplete_http)
    if incomplete_headers or checks["web.security_headers"]["status"] == "failed":
        checks["web.security_headers"]["status"] = "failed"
        reasons = [checks["web.security_headers"]["reason"]] if checks["web.security_headers"]["reason"] else []
        if incomplete_headers:
            reasons.append("headers not evaluated for: " + ", ".join(incomplete_headers))
        checks["web.security_headers"]["reason"] = "; ".join(dict.fromkeys(reasons))
    for name in ANALYSIS_CHECKS:
        if incomplete_headers or checks[name]["status"] == "failed":
            checks[name]["status"] = "failed"
            checks[name]["reason"] = checks[name]["reason"] or (
                "responses not evaluated for: " + ", ".join(incomplete_headers or paths))
        elif not checks[name]["coverage"]:
            checks[name]["status"] = "failed"
            checks[name]["reason"] = "no path produced a response"
    if checks["web.server_header"]["coverage"] == [] and checks["web.server_header"]["status"] == "passed":
        checks["web.server_header"]["status"] = "failed"
        checks["web.server_header"]["reason"] = "no path produced a response"

    # Derive statuses from findings where the check completed with issues.
    for name, check in checks.items():
        if check["status"] == "passed" and any(f["check_id"] == name for f in findings):
            check["status"] = "findings"

    required_incomplete = [c for c in REQUIRED_CHECKS if checks[c]["status"] in ("failed", "skipped")
                           and not (c == "web.tls" and parts.scheme == "http")]
    report = {
        "run_id": run_id,
        "outcome": "partial" if required_incomplete else "complete",
        "asset_id": args.asset,
        "environment": args.env,
        "deployment_id": env.get("deployment_id"),
        "workflow_version": WORKFLOW_VERSION,
        "profile": {"profile_id": profile.get("profile_id"), "version": profile.get("version")},
        "scope": {"origin": origin, "paths": paths},
        "started_at": started.isoformat(),
        "finished_at": utcnow().isoformat(),
        "checks": [dict(check_id=c, **checks[c]) for c in REQUIRED_CHECKS],
        "findings": findings,
        "redirects": redirects,
        "evidence": evidence,
        "model_review": {"status": "not_requested", "note": "no model call in this run"},
    }
    return report, None


def render_markdown(report):
    if report.get("outcome") == "rejected":
        return f"# Web check rejected\n\nReason: {report['reason']}\n"
    lines = [
        f"# Web configuration check: {report['asset_id']} ({report['environment']})",
        "",
        f"- Run ID: `{report['run_id']}`",
        f"- Outcome: **{report['outcome']}**",
        f"- Origin: `{report['scope']['origin']}`",
        f"- Workflow version: {report['workflow_version']}",
        "",
        "## Coverage",
        "",
        "| Check | Status | Reason |",
        "|---|---|---|",
    ]
    for c in report["checks"]:
        lines.append(f"| {c['check_id']} | {c['status']} | {c['reason'] or ''} |")
    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("No findings in completed checks.")
    for f in report["findings"]:
        lines += [
            f"### {f['title']}",
            f"- ID: `{f['finding_id']}` · Rule: `{f['rule_id']}` · Location: {f['location']}",
            f"- Severity: {f['severity']} · Confidence: {f['confidence']} · Owner: {f['owner']}",
            f"- Evidence: `{f['evidence_id']}`",
            f"- Fix: {f['suggested_fix']}",
            f"- Verify: {f['verification_step']}",
            f"- Human validation required: {'yes' if f['requires_human_validation'] else 'no'}",
            "",
        ]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--registry", required=True, help="asset registry JSON")
    parser.add_argument("--profile", required=True, help="check profile JSON")
    parser.add_argument("--asset", required=True)
    parser.add_argument("--env", required=True)
    parser.add_argument("--deployment-id", default=None)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--ca-file", default=None,
                        help="optional extra CA bundle (for example an internal CA); verification stays on")
    parser.add_argument("--deadline-seconds", type=int, default=240)
    parser.add_argument("--out-json", required=True)
    parser.add_argument("--out-md", default=None)
    args = parser.parse_args(argv)

    try:
        report, rejection = run(args)
    except (OSError, json.JSONDecodeError, ssl.SSLError) as exc:
        print(f"internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if rejection is not None:
        with open(args.out_json, "w", encoding="utf-8") as fh:
            json.dump(rejection, fh, indent=2)
        print(f"rejected: {rejection['reason']}", file=sys.stderr)
        return 2

    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(report))
    print(f"outcome={report['outcome']} findings={len(report['findings'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
