# Implementation specification

[Project plan](../README.md) · [Architecture](ARCHITECTURE.md) · [Practice and rollout](PRACTICE.md)

## Run contract

**SR-01 · Scope.** The manual event includes `run_id`, `asset_id`, `environment`, `commit_sha`, and `deployment_id`. The optional field is `nikto_report_id`. Treat the first rehearsal as a request for `training-web` in `staging`. Obtain its actual checkout, revision, deployment and approved origins from CI and the registry. Reject unknown or inactive assets, mismatched code and deployment references, and arbitrary target URLs before reaching a target or the model. Store the rejection in CI run records.

**SR-02 · Execution and coverage.** Every check emits one status: `passed` means completed with zero findings, `findings` means completed with findings, `failed` means incomplete, and `skipped` includes an explicit reason. A failed or skipped required check makes the report partial. If a redirect points outside the approved origin, record the response metadata and mark checks that depended on following it as incomplete. An absent optional report is skipped and visible. Reserve time to assemble and publish before the 300-second run deadline. An external CI timeout that prevents publication must fail the job and alert the security on-call.

## Component contracts

| Operation | Input and expected result | Permission |
|---|---|---|
| Resolve scope | Asset, environment, commit and deployment IDs → versioned asset record and check profile | Registry read |
| Check code | Trusted checkout at pinned commit → normalized Bandit findings and check status | Local source read |
| Check dependencies | Lockfile or SBOM and advisory snapshot → package, version, advisory ID, check status and snapshot age | Local input read |
| Check web configuration | Approved origin and paths → TLS validity, configured header checks and redirect metadata | Fixed configuration reads only |
| Import security report | Optional report reference → parsed Nikto findings with provenance | Access-controlled artifact read |
| Review evidence | Approved redacted report projection → structured commentary keyed by finding ID | Optional model API call through gateway |
| Publish report | Validated final report and run ID → stable artifact ID | CI report store write, CI publisher service account only |

**SR-03 · Evidence.** Each check records its version, state, reason if incomplete, evidence IDs, and coverage scope. The pilot check profile defines required headers by path, the TLS validity rule, the maximum acceptable advisory snapshot age, and per-request timeouts. Missing or stale advisory data makes the dependency check incomplete. Each finding records a stable ID, check and rule, location or component, evidence reference, severity, confidence, owner, suggested fix and verification step. Raw tool output is restricted to CI. The model projection allows typed check names, statuses, rule and evidence IDs, and approved structured facts only. Drop response bodies, credential material, cookie values and raw report prose. Treat malformed optional imports as a failed import. A server version inferred solely from an HTTP header is marked for human validation against deployed inventory.

**SR-04 · Comparison.** Compute finding IDs from the asset, environment, check, rule, and stable location or component. Compare with the latest eligible report for that asset and environment. Mark a previous finding fixed only when a comparable check completed, still covered its location or component, and did not reproduce the finding. Failed or skipped checks preserve the previous finding and label its current state unverified. Treat changed check semantics as a coverage break until a reviewer approves a mapping.

**SR-05 · Model review.** Initial model `claude-sonnet-5-5`, effort `medium`. Pin the workflow, prompt, checks, and model identifier per release. Model input and output caps are 16,000 and 2,000 tokens, with a 30-second call deadline and one call per run. [ASSUMPTION] Initial ceilings are USD 0.25 per run and USD 20 per month. The gateway calculates the upper-bound cost from configuration, reserves it atomically, and reconciles returned usage. Retain unresolved spend reservations until reconciled. If policy blocks cloud processing, the budget is unavailable, or output validation fails, publish the deterministic report with the model status. Validate the response schema, evidence references and finding IDs before attaching commentary. The model cannot change facts, finding state or coverage.

**SR-06 · Report and retry.** Publish a JSON record and a readable Markdown view with a stable report reference. Include scope, workflow version, coverage table, findings, comparison baseline, run outcome, model status, duration and recorded cost. Use atomic publication keyed by `run_id`. A repeated request with the same input fingerprint reuses the completed report. A conflicting input fingerprint fails. For concurrent attempts use a run lock or equivalent atomic ownership. A transient publication failure retries the same report and key. A deliberate rerun of checks gets a fresh run ID.

**SR-07 · Operations.** Record run and report IDs, timestamps, check statuses, durations, workflow and tool versions, model tokens and cost. Route failed required checks, invalid model output, budget blocks, credential failures, job timeouts, and publication failures to the security on-call via the CI notification path. Keep logs free of raw evidence and credentials. Keep automation paused until the manual rehearsal and acceptance suite pass.

## Acceptance

The pilot passes when each input resolves only within its documented scope, coverage matches actual execution, report facts trace to real evidence, retries leave one report per run, model failure preserves a usable report, and corrected findings close only after a comparable check. See [practice scenarios](PRACTICE.md#acceptance-scenarios) for inputs and expected results.
