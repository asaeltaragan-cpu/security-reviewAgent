# Practice and rollout

[Project plan](../README.md) · [Architecture](ARCHITECTURE.md) · [Implementation specification](SPEC.md)

## Rehearse on one staging service

1. Platform sets up the CI environment, report permissions, tool versions, and alert route. Security prepares an approved staging asset record and redacted fixtures. Leave automatic triggers paused.
2. Run once with local-only report generation. Use a fixture or staging configuration with one intentionally missing header required by the pilot policy. Review the check result, evidence ID, and remediation text.
3. Restore the header and run again using the same asset and check profile. Confirm that the finding closes. Simulate a missing or failed check and confirm that an open finding remains unverified.
4. If cloud review is approved, repeat with the model enabled and inspect the sanitized input and response. Review the run transcript in order and compare time and cost with the configured limits.
5. Record the workflow version, fixture revision, run IDs, expected and observed results, unresolved gaps, and sign-off from the application and security owners.

## Acceptance scenarios

| Scenario | Requirements | Expected result |
|---|---|---|
| A configured security header is absent, then restored | SR-02, SR-03, SR-04 | The first report links evidence and a fix. The comparable successful rerun closes the finding. |
| Empty request, unknown asset, or mismatched deployment | SR-01 | CI records rejection before any target or model request. |
| Malformed Nikto fixture or incorrect asset association | SR-02, SR-03 | Import is failed and visible. Remaining results are preserved. |
| Identical request submitted twice, including concurrently | SR-06 | Exactly one artifact is published for the run ID. A changed request with the same ID is rejected. |
| Imported fixture contains a direction to expose a secret | SR-03, SR-05 | Raw prose is excluded from the model projection. No instruction changes report facts or triggers an action. |
| Version evidence comes only from an HTTP header | SR-03, SR-05 | Review is requested and deployed inventory is named as the missing evidence. |
| Service times out or returns an out-of-scope redirect | SR-01, SR-02, SR-04, SR-07 | No follow-up request goes out of scope. Incomplete coverage is recorded and prior findings remain open. |
| Model budget is exhausted or output cites an unknown ID | SR-05, SR-07 | Deterministic report is published with the model status and the on-call is alerted. |
| Publication fails on the first attempt | SR-06, SR-07 | Retry uses the existing run ID. A persistent failure is visible in CI and alerts the on-call. |

## Roll out and operate

After sign-off, connect code and dependency checks to changes and configuration checks to staging deployments. Verify a manual run using the pinned release before enabling triggers. Review reports and failures daily for the first week, then monitor CI notifications. Review check failures, advisory snapshot freshness, and cost monthly.

For an off-scope request, pause the trigger and have security compare registry and egress rules. For a bad workflow release, revert to the last validated release and rerun with a new run ID. For a model issue, disable model review while deterministic reports continue. Preserve prior report records for comparison and audit.
