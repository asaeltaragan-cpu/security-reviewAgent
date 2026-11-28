# Security auditor

Files for the `security-auditor` agent (`.claude/agents/security-auditor.md`). The design, contracts, and acceptance scenarios are in `docs/`. This folder holds the runnable parts.

## Layout

| Path | Purpose | Owner |
|---|---|---|
| `registry/asset-registry.json` | Approved assets, environments, origins, paths, deployment IDs | Security |
| `profiles/web-baseline.json` | Check rules: required headers, TLS minimum days, timeouts | Security (versioned) |
| `scripts/web_check.py` | Web configuration check. Standard library only. | Platform |
| `tests/test_scope.py` | Scope and redirect rules. No network needed. | Platform |
| `reports/` | Local reports. Git-ignored. Raw evidence stays here and must not be committed. | Auditor |

## Run

```bash
# Scope and redirect tests
python3 -m unittest discover -s security/tests -v

# Web configuration check for one registered asset and environment
python3 security/scripts/web_check.py \
  --registry security/registry/asset-registry.json \
  --profile security/profiles/web-baseline.json \
  --asset training-web --env staging \
  --out-json security/reports/training-web-staging-web.json \
  --out-md security/reports/training-web-staging-web.md
```

Exit codes: `0` report written (check its `outcome`), `2` rejected before any request, `1` internal error.

Use `--ca-file` only for an approved internal CA. Certificate verification is never disabled.

## Guarantees the script enforces

- Targets come only from the registry. The script takes no URL argument.
- Requests are `GET` to registered paths. Redirects are not followed. A redirect outside the origin marks the dependent check `failed` (incomplete).
- Response bodies are never read or stored. Evidence keeps header names and status codes.
- A certificate that fails verification is a `high` finding. The request is not retried without verification.
- A missing or failed required check makes the report `partial`.

## Before the first real run (open items)

1. Replace every `REPLACE:` value in the registry. The current `training-web` entry is a placeholder.
2. Confirm the required headers and the TLS minimum in the profile with the security owner.
3. Add `security/reports/` to `.gitignore` (done in this change).
4. Rehearse using `docs/PRACTICE.md`, steps 2 and 3: remove one header on staging, confirm the finding, restore it, confirm it closes.

## Not in this version

- Nikto import (the agent reports it as skipped).
- Bandit and OSV-Scanner wiring (the agent runs them only when a source path is registered and the tools are installed).
- The CI pipeline and the model gateway described in `docs/SPEC.md`. This agent is the interactive counterpart and makes no model call.

## Change control

A change to a check rule, a profile value, or the script's behavior is a reviewed change. Bump `WORKFLOW_VERSION` in `web_check.py` and the profile `version`. Then update the matching scenario in `docs/PRACTICE.md`.
