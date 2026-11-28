#!/usr/bin/env python3
"""Compare two web_check reports for the same asset and environment (SPEC SR-04).

A previous finding is `fixed` only when a comparable check completed in the
current run, still covered the finding's location, and did not reproduce it.
Otherwise it is `unverified`. A changed workflow or profile version is a
coverage break: nothing is marked fixed until a reviewer passes --approve-mapping.

Usage: compare.py PREVIOUS.json CURRENT.json --out-json OUT.json [--approve-mapping]
"""

import argparse
import json
import sys


def location_key(finding):
    """Origin for TLS findings, otherwise the request path."""
    loc = finding["location"]
    return loc.split()[1] if loc.startswith("GET ") else loc


def compare(previous, current, approve_mapping=False):
    for key in ("asset_id", "environment"):
        if previous.get(key) != current.get(key):
            raise ValueError(f"reports are for different {key}: {previous.get(key)!r} vs {current.get(key)!r}")
    for report in (previous, current):
        if report.get("outcome") == "rejected":
            raise ValueError("a rejected run cannot be compared")

    changed = (previous.get("workflow_version") != current.get("workflow_version")
               or previous.get("profile") != current.get("profile"))
    coverage_break = changed and not approve_mapping

    current_ids = {f["finding_id"] for f in current["findings"]}
    previous_ids = {f["finding_id"] for f in previous["findings"]}
    checks = {c["check_id"]: c for c in current["checks"]}

    result = {"asset_id": current["asset_id"], "environment": current["environment"],
              "previous_run_id": previous["run_id"], "current_run_id": current["run_id"],
              "coverage_break": coverage_break, "new": [], "still_open": [], "fixed": [], "unverified": []}

    for finding in current["findings"]:
        if finding["finding_id"] not in previous_ids:
            result["new"].append(finding["finding_id"])

    for finding in previous["findings"]:
        fid = finding["finding_id"]
        if fid in current_ids:
            result["still_open"].append(fid)
            continue
        check = checks.get(finding["check_id"])
        covered = bool(check) and check["status"] != "skipped" and location_key(finding) in check["coverage"]
        if coverage_break:
            reason = "workflow or profile version changed; reviewer must approve the mapping"
        elif not covered:
            reason = "the current run did not cover this location"
        else:
            reason = None
        if reason:
            result["unverified"].append({"finding_id": fid, "reason": reason})
        else:
            result["fixed"].append(fid)
    return result


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("previous")
    parser.add_argument("current")
    parser.add_argument("--out-json", required=True)
    parser.add_argument("--approve-mapping", action="store_true")
    args = parser.parse_args(argv)
    with open(args.previous, encoding="utf-8") as fh:
        previous = json.load(fh)
    with open(args.current, encoding="utf-8") as fh:
        current = json.load(fh)
    try:
        result = compare(previous, current, args.approve_mapping)
    except ValueError as exc:
        print(f"cannot compare: {exc}", file=sys.stderr)
        return 2
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(f"new={len(result['new'])} still_open={len(result['still_open'])} "
          f"fixed={len(result['fixed'])} unverified={len(result['unverified'])} "
          f"coverage_break={result['coverage_break']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
