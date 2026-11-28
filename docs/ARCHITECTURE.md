# Architecture

[Project plan](../README.md) · [Implementation specification](SPEC.md) · [Practice and rollout](PRACTICE.md)

## Components and ownership

| Component | Responsibility | Owner |
|---|---|---|
| Asset registry | Approved environment, repository, deployment, exact service origins and check paths, check profiles, and remediation owner | Security |
| CI orchestrator | Validates the request, dispatches a fixed set of checks, sets deadlines, and publishes the report | Platform |
| Check workers | Read a trusted code checkout, dependency manifests, approved web responses, and optional imported reports | Platform |
| Normalizer and redactor | Validate source formats, attach provenance and stable IDs, and retain approved evidence fields | Security and platform |
| Optional model gateway | Enforce policy and cost limits, send approved evidence, and validate model output | Platform |
| Reports and audit store | Store raw artifacts under restricted access, redacted reports, and run metadata | Platform |

## Flow

```mermaid
flowchart TD
    A[Manual CI request] --> B[Validate scope against asset registry]
    B --> C[Run fixed checks and read optional report]
    C --> D[Normalize and redact evidence]
    D --> E[Build deterministic report and compare with baseline]
    E --> F{Approved model review within budget?}
    F -->|Yes| G[Single call through model gateway]
    F -->|No| H[Publish deterministic report]
    G --> I{Response validates?}
    I -->|Yes| J[Publish report with model commentary]
    I -->|No| H
```

## The five design parts

- **Model.** Claude Sonnet 5.5 at medium effort is the initial choice for explaining evidence and prioritizing fixes. CI provides facts and state. The model supplies review commentary. [Claude model documentation](https://platform.claude.com/docs/en/models/overview)
- **Tools.** CI owns the tool calls and permissions. The model receives structured data and has zero tools, including web, shell, and connectors. See [component contracts](SPEC.md#component-contracts).
- **Memory.** The current request contains redacted evidence, check states, and relevant baseline facts. Security maintains read-only review rules in version control. The asset registry and CI artifact store hold records across runs. Credentials stay in the CI vault.
- **Goal.** Deliver an evidence-backed report for developers, with a clear review queue and instructions for verifying fixes. See [system instructions](SYSTEM-INSTRUCTIONS.md).
- **Loop.** One bounded pass through scope, checks, report assembly, optional model review, and publication. CI stops on invalid scope, records check failures, and falls back to a deterministic report when model review is unavailable.

## Trust boundaries

The CI worker uses a controlled checkout and approved network destinations. The web check sends unauthenticated configuration requests only to the declared origin and paths, with short timeouts and no automatic redirect following. It records redirect metadata locally and validates its destination against policy. The model gateway is a distinct execution boundary. Its sole API destination is `api.anthropic.com` when enabled. The dependency check reads an offline advisory snapshot made available by the platform team. Raw scanner outputs, full responses, and credentials stay in the controlled environment.

Bandit analyzes Python source. OSV-Scanner checks known vulnerable versions in dependency records. Nikto output enters only through the import of a report already produced by the security team. A tool failure becomes a reportable coverage gap. [Bandit](https://github.com/PyCQA/bandit) · [OSV-Scanner](https://google.github.io/osv-scanner/) · [Nikto](https://cirt.net/nikto/)

## Risk register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Prompt injection in imported content | Medium | High | Allowlist normalized fields, expose zero model tools, and validate output against actual finding and evidence IDs. |
| Duplicate report writes | Medium | Medium | One publisher, stable run ID, atomic create-if-absent, and conflict detection. |
| Runaway cost | Low | Medium | Reserve budget before the call, cap tokens and calls, and fall back to local output. |
| Silent failure | Medium | High | Explicit per-check status, partial reports, watchdog, and security on-call alerts. |
| An out-of-scope request | Low | High | Resolve targets from the approved registry and enforce network egress separately. |
| Disclosure of sensitive evidence | Medium | High | Restrict raw artifacts and filter model-bound data to approved fields. |
| Incorrect closure | Medium | High | Require a comparable successful check with confirmed coverage of the prior finding location. |
