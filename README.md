# Security Review

Security Review is a CI workflow that checks approved websites and services for configuration, code, and dependency issues. It optionally makes one Claude call to help developers prioritize and explain the evidence. Adding a check requires a reviewed workflow change and a new version.

**Status** · Implementation and operating plan for v1. The pilot has yet to be implemented or rehearsed.

## Read in order

1. [Architecture](docs/ARCHITECTURE.md) defines system boundaries, ownership, data flow, and the risk register.
2. [Implementation specification](docs/SPEC.md) defines inputs, component contracts, state, and acceptance requirements.
3. [Practice and rollout](docs/PRACTICE.md) guides the manual rehearsal, acceptance tests, incident response, and rollout.
4. [System instructions](docs/SYSTEM-INSTRUCTIONS.md) is the paste-ready prompt for the optional model call.

## Security auditor agent

`.claude/agents/security-auditor.md` is a Claude Code subagent that audits assets listed in `security/registry/asset-registry.json`. It runs the fixed checks in `security/scripts/` and cannot target anything outside the registry. Setup, run commands, and open items are in [security/README.md](security/README.md).

## Pilot

[ASSUMPTION] Start with one Python service in staging, using a manual CI trigger. The application team owns fixes, and the security team owns asset approval, review policy, and exception decisions. The security on-call receives workflow failures. A review can operate entirely on local evidence. Cloud model review requires organizational approval to send the approved, redacted fields.

A run produces one access-controlled CI report showing which checks ran, what the evidence supports, who owns the findings, and how to verify fixes. A finding stays open when its check could not be completed. Pilot exit requires passing every scenario in the practice guide and recording sign-off from the application and security owners.

## Why this design

| Decision question | Result |
|---|---|
| Are the collection steps hard to define in advance? | No. The pilot uses fixed code, dependency, and configuration checks with known inputs. |
| Does model judgment add enough value? | Use one bounded call to explain priority and suggest remediation. Measure its value and cost during rehearsal. |
| Can the model do the assigned task reliably? | It can summarize structured evidence. Validate its evidence references and route ambiguous claims to human review. |
| Can mistakes be caught and corrected? | Report facts and status transitions are computed by CI. Reviewers can correct summaries and replay a versioned workflow. |

For a change in scope, update the architecture first, then the spec, then the matching practice scenarios. Use the requirement IDs in the spec and practice guide to verify the change.
