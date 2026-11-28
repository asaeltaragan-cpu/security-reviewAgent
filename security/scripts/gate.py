#!/usr/bin/env python3
"""Pre-launch gate. Reads a web_check JSON report and prints a verdict.

Verdict "block" (exit 1) when:
- the report is not complete (any required check failed or skipped), or
- any finding has severity high or medium, or
- the report was rejected (no run happened).
Verdict "launch-ok" (exit 0) otherwise. Low and informational findings are listed but do not block.
"""

import json
import sys

BLOCKING_SEVERITIES = {"high", "medium"}


def decide(report):
    reasons = []
    if report.get("outcome") == "rejected":
        return "block", [f"run rejected: {report.get('reason', 'unknown')}"]
    if report.get("outcome") != "complete":
        incomplete = [c["check_id"] for c in report.get("checks", []) if c["status"] in ("failed", "skipped")]
        reasons.append("incomplete coverage: " + ", ".join(incomplete))
    for f in report.get("findings", []):
        if f.get("severity") in BLOCKING_SEVERITIES and not f.get("requires_human_validation"):
            reasons.append(f"{f['severity']}: {f['rule_id']} at {f['location']} ({f['finding_id']})")
    return ("block" if reasons else "launch-ok"), reasons


def main(argv):
    if len(argv) != 2:
        print("usage: gate.py <web-report.json>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        verdict, reasons = decide(json.load(fh))
    print(f"VERDICT: {verdict}")
    for r in reasons:
        print(f"  - {r}")
    return 0 if verdict == "launch-ok" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
