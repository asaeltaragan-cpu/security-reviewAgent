#!/usr/bin/env python3
"""Pre-launch fix report. Turns a web_check report into a prioritised fix plan.

Usage: fix_report.py REPORT.json --out-md OUT.md [--comparison COMPARISON.json]

The verdict comes from gate.decide, so the report and the CI gate always agree.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
import gate  # noqa: E402

RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def sort_key(finding):
    return (RANK.get(finding["severity"], 9), finding["location"], finding["rule_id"])


def finding_block(f, number):
    return [
        f"### {number}. {f['title']}",
        f"- Severity: {f['severity']} | Confidence: {f['confidence']} | Owner: {f['owner']}",
        f"- Where: {f['location']} | Rule: `{f['rule_id']}` | Finding ID: `{f['finding_id']}`",
        f"- Fix: {f['suggested_fix']}",
        f"- Verify: {f['verification_step']}",
        f"- Evidence: `{f['evidence_id']}`",
        "",
    ]


def render(report, comparison=None):
    if report.get("outcome") == "rejected":
        return f"# Pre-launch fix report\n\nVerdict: **BLOCK**\n\nThe run was rejected before any check: {report['reason']}\n"

    verdict, reasons = gate.decide(report)
    findings = sorted(report["findings"], key=sort_key)
    blocking = [f for f in findings if f["severity"] in gate.BLOCKING_SEVERITIES
                and not f["requires_human_validation"]]
    human = [f for f in findings if f["requires_human_validation"]]
    other = [f for f in findings if f not in blocking and f not in human]
    gaps = [c for c in report["checks"] if c["status"] in ("failed", "skipped")]

    lines = [
        f"# Pre-launch fix report: {report['asset_id']} ({report['environment']})",
        "",
        f"Verdict: **{'BLOCK' if verdict == 'block' else 'LAUNCH OK'}**",
        "",
    ]
    for reason in reasons:
        lines.append(f"- {reason}")
    lines += [
        "",
        f"Run `{report['run_id']}` | outcome: {report['outcome']} | origin: `{report['scope']['origin']}` "
        f"| workflow {report['workflow_version']} | profile {report['profile'].get('profile_id')} "
        f"{report['profile'].get('version')}",
        "",
        f"Findings: {len(blocking)} blocking, {len(other)} other, {len(human)} for human validation. "
        f"Coverage gaps: {len(gaps)}.",
        "",
    ]

    number = 1
    if blocking:
        lines += ["## Fix before launch", ""]
        for f in blocking:
            lines += finding_block(f, number)
            number += 1
    if other:
        lines += ["## Fix soon (does not block launch)", ""]
        for f in other:
            lines += finding_block(f, number)
            number += 1
    if human:
        lines += ["## Needs human validation", ""]
        for f in human:
            lines += finding_block(f, number)
            number += 1
    if gaps:
        lines += ["## Coverage gaps (these checks did not complete)", "",
                  "| Check | Status | Reason |", "|---|---|---|"]
        for c in gaps:
            lines.append(f"| {c['check_id']} | {c['status']} | {c['reason'] or ''} |")
        lines += ["", "A gap means the area is unverified, not that it is safe.", ""]
    if comparison:
        lines += ["## Changes since the previous run", ""]
        if comparison["coverage_break"]:
            lines.append("Coverage break: the workflow or profile version changed. "
                         "Nothing is marked fixed until a reviewer approves the mapping.")
        lines.append(f"- New: {len(comparison['new'])}")
        lines.append(f"- Still open: {len(comparison['still_open'])}")
        lines.append(f"- Fixed (verified by a comparable check): {len(comparison['fixed'])}")
        lines.append(f"- Unverified: {len(comparison['unverified'])}")
        for item in comparison["unverified"]:
            lines.append(f"  - `{item['finding_id']}`: {item['reason']}")
        lines.append("")
    lines += ["## After fixing", "",
              "Re-run the check on the new deployment, then compare with this run. "
              "A finding closes only when a comparable check completes and does not reproduce it.", ""]
    return "\n".join(lines)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("report")
    parser.add_argument("--out-md", required=True)
    parser.add_argument("--comparison", default=None)
    args = parser.parse_args(argv)
    with open(args.report, encoding="utf-8") as fh:
        report = json.load(fh)
    comparison = None
    if args.comparison:
        with open(args.comparison, encoding="utf-8") as fh:
            comparison = json.load(fh)
    with open(args.out_md, "w", encoding="utf-8") as fh:
        fh.write(render(report, comparison))
    print(f"fix report written: {args.out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
