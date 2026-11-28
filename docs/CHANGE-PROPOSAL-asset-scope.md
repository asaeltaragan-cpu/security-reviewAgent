# Change proposal: asset scope is set by registration, not by a named pilot asset

Status: proposed, not yet approved. Applies the repository rule "architecture first, then spec, then practice". Nothing here changes the scope rules: targets still come only from the registry, and no arbitrary URL is accepted.

## 1. Architecture (`docs/ARCHITECTURE.md`)

Replace the asset registry row in "Components and ownership" with:

| Component | Responsibility | Owner |
|---|---|---|
| Asset registry | Approved assets. Each entry has an environment, exact origin, check paths, deployment ID, remediation owner, and approver. Entries are added only after ownership verification and security owner approval. | Security |

Add to the "Flow" section, before "Manual CI request":

- A requester submits a registration request for a website or service. Ownership is verified by a challenge file served over HTTPS without redirects. The security owner approves and adds the entry. A request grants no access by itself.

Add to the risk register:

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| A tester registers a site they do not control | Medium | High | Ownership challenge on the origin, private and internal names rejected, security owner approval, CODEOWNERS review of the registry. |

## 2. Specification (`docs/SPEC.md`)

Replace this sentence in SR-01:

> Treat the first rehearsal as a request for `training-web` in `staging`.

with:

> The first rehearsal uses one registered asset selected by the security owner. The spec does not name a target. Any asset in the registry with status `active` may be audited through the same contract.

All other SR-01 requirements stay as they are.

## 3. Practice (`docs/PRACTICE.md`)

Add one acceptance scenario to the table:

| Scenario | Requirements | Expected result |
|---|---|---|
| Registration request for an origin the requester does not control, or an origin not yet approved | SR-01 | Request is rejected or stays unverified. No audit runs against the origin. |

In "Rehearse on one staging service", step 1, replace "Security prepares an approved staging asset record" with "Security approves a staging asset record through the registration flow".

## What does not change

- Targets come only from the registry.
- Requests are GET only, with no redirect following.
- The model has no tools and no target access.
- Registry and profile changes need the security owner's review.
