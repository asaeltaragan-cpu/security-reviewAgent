# Security auditor

Files for the `security-auditor` agent (`.claude/agents/security-auditor.md`). The design, contracts, and acceptance scenarios are in `docs/`. This folder holds the runnable parts.

## Layout

| Path | Purpose | Owner |
|---|---|---|
| `registry/asset-registry.json` | Approved assets, environments, origins, paths, deployment IDs | Security |
| `profiles/web-baseline.json` | Check rules: required headers, TLS minimum days, timeouts | Security (versioned) |
| `scripts/web_check.py` | Web configuration check. Standard library only. | Platform |
| `scripts/analyze.py` | Passive response analysis: HSTS and CSP quality, cookies, CORS, disclosure headers. | Platform |
| `scripts/compare.py` | Compares two runs: new, still open, fixed, unverified (SR-04). | Platform |
| `scripts/gate.py` | Pre-launch verdict: launch-ok or block. | Platform |
| `scripts/fix_report.py` | Prioritised pre-launch fix report. | Platform |
| `scripts/register_asset.py` | Registration requests: validation and ownership check. | Platform |
| `requests/` | Submitted registration requests. A request grants no access. | Requesters |
| `../.github/CODEOWNERS` | Only the security owner approves registry and profile changes. | Security |
| `tests/` | Scope, redirect, and request-validation tests. No network needed. | Platform |
| `proposals/` | Proposed registry values written by the auditor during setup. Not read by scripts. | Auditor |
| `reports/` | Local reports. Git-ignored. Raw evidence stays here and must not be committed. | Auditor |

## Run

```bash
# Scope and redirect tests
python3 -m unittest discover -s security/tests -v

# Web configuration check for one registered asset and environment
python3 security/scripts/web_check.py \
  --registry security/registry/asset-registry.json \
  --profile security/profiles/web-baseline.json \
  --asset <asset_id> --env <environment> \
  --out-json security/reports/<asset_id>-<environment>-web.json \
  --out-md security/reports/<asset_id>-<environment>-web.md
```

Exit codes: `0` report written (check its `outcome`), `2` rejected before any request, `1` internal error.

Use `--ca-file` only for an approved internal CA. Certificate verification is never disabled.

## Register a new asset (any tester)

1. Copy `security/requests/EXAMPLE.json` to `security/requests/<asset_id>-<environment>.json` and fill it in. Only `https` origins that are public domain names are accepted.
2. `python3 security/scripts/register_asset.py submit --request security/requests/<asset_id>-<environment>.json`. This prints the challenge path.
3. Publish the token printed by `submit` as the body of that path on the site. It must be served with no redirect.
4. `python3 security/scripts/register_asset.py verify --request <same file>`. This proves ownership of the origin.
5. The security owner reviews the request and adds the approved entry to `asset-registry.json` with `status: active`. CODEOWNERS requires their approval for the change.

A verified request is not an approval. Until step 5 is merged, the auditor refuses the asset.

## Pre-launch flow

1. Run `web_check.py` against the deployed staging build. Save the report as `security/reports/<asset_id>-<environment>/<run_id>.json`.
2. `gate.py <report>` returns `launch-ok` (exit 0) or `block` (exit 1). Any medium or high finding, or any check that did not complete, blocks.
3. `fix_report.py <report>` writes the fix plan: blocking fixes first, each with owner, fix, and verification step.
4. After the team fixes the issues, deploy and run again. `compare.py <previous> <current>` marks a finding `fixed` only when a comparable check completed and covered the same location.
5. A change in the workflow or profile version is a coverage break. Nothing is marked fixed until the security owner approves the mapping.

What the checks cover today: TLS validity and expiry, required headers per path, HSTS and CSP quality, framing protection, cookie flags, CORS, technology disclosure headers, server errors. They do not cover authentication or authorization logic, injection, business logic, non-web services and open ports, or anything behind a login. A clean result means these checks passed, not that the site is secure.

## Guarantees the script enforces

- Targets come only from the registry. The script takes no URL argument.
- Requests are `GET` to registered paths. Redirects are not followed. A redirect outside the origin marks the dependent check `failed` (incomplete).
- Response bodies are never read or stored. Evidence keeps header names and status codes.
- A certificate that fails verification is a `high` finding. The request is not retried without verification.
- A missing or failed required check makes the report `partial`.

## Draft asset setup

When an asset is `draft`, the auditor asks for the missing values, writes `security/proposals/<asset>-<env>.json`, and opens a draft PR that contains only that file. The security owner reviews it, copies the approved values into `asset-registry.json` in a separate PR, sets `approved_by`, and sets `status` to `active`. The auditor never merges or approves.

## Before the first real run (open items)

1. Register the sites and services you want to check, using the registration flow above or a reviewed PR to `asset-registry.json`. The registry is empty now.
2. Confirm the required headers and the TLS minimum in the profile with the security owner.
3. Add `security/reports/` to `.gitignore` (done in this change).
4. Rehearse using `docs/PRACTICE.md`, steps 2 and 3: remove one header on staging, confirm the finding, restore it, confirm it closes.

## Not in this version

- Nikto import (the agent reports it as skipped).
- Bandit and OSV-Scanner wiring (the agent runs them only when a source path is registered and the tools are installed).
- The CI pipeline and the model gateway described in `docs/SPEC.md`. This agent is the interactive counterpart and makes no model call.

## Change control

A change to a check rule, a profile value, or the script's behavior is a reviewed change. Bump `WORKFLOW_VERSION` in `web_check.py` and the profile `version`. Then update the matching scenario in `docs/PRACTICE.md`.
