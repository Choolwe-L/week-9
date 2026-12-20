# `idor_scanner.py` — IDOR / BOLA scanner

## Purpose
Automate the IDOR testing performed by hand in Weeks 7–8. Given an endpoint
template containing an `{id}` placeholder and a list of candidate IDs, the
script authenticates as a low-privilege account and requests every object,
classifying each result and reporting **potential IDOR** — any object that was
returned (`2xx`) and that the caller is not expected to own.

### Classification
| Verdict | Condition |
|---------|-----------|
| `ACCESSIBLE` | `2xx` — object returned (potential IDOR if not owned) |
| `DENIED` | `401` / `402` / `403` — correctly refused |
| `ABSENT` | `404` — no such object |
| `ERROR` | transport error / `5xx` |

The `--owned` flag lists IDs the account legitimately owns so they are excluded
from the finding count — the difference between a raw signal and a triaged one.

## Usage
```bash
python -m toolkit.idor_scanner --help

# sweep workout-plan IDs on the vulnerable API as bob (owns none)
python -m toolkit.idor_scanner -e "/api/v1/plans/{id}" --ids payloads/ids.txt --user bob

# same sweep on the hardened API
python -m toolkit.idor_scanner -e "/api/v2/plans/{id}" --ids payloads/ids.txt --user bob

# numeric range instead of a file, excluding an owned id
python -m toolkit.idor_scanner -e "/api/v1/classes/{id}" --range 1-5 --owned 1
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--target URL` | `$TARGET` or localhost | base URL (**localhost only**) |
| `-e, --endpoint T` | *(required)* | template containing `{id}` |
| `--ids FILE` | — | payload file of IDs (`payloads/ids.txt`) |
| `--range A-B` | — | inclusive numeric range (alternative to `--ids`) |
| `--user NAME` | `bob` | account to authenticate as |
| `--version v1\|v2` | inferred from endpoint | API version |
| `--owned CSV` | empty | IDs the user owns (excluded from findings) |
| `-o, --output F` | `idor_scan_results` | JSON evidence filename |

**Exit codes:** `0` no potential IDOR · `2` potential IDOR found · `3` usage/safety error.

## Result on the lab (`/plans/{id}`, as `bob`)
| id | v1 | v2 | note |
|----|----|----|------|
| 1 | `200` ACCESSIBLE | `200` ACCESSIBLE | public free plan — accessible by design |
| 2 | `200` ACCESSIBLE | `402` DENIED | premium plan: v1 leaks it, v2 paywalls it |
| 3 | `200` ACCESSIBLE | `404` ABSENT | Alice's draft: v1 leaks it, v2 hides it |
| 4–6 | `404` | `404` | no such plan |

v1 exposed **3/6** objects (including paid and private content); v2 exposed only
the one public plan. The id-1 hit on v2 is a *potential* IDOR that triage
confirms is intended (a public free plan) — exactly why the tool reports
"potential", and what `--owned`/analyst review is for. See
`evidence/idor_scan_v1_plans.json` and `evidence/idor_scan_v2_plans.json`.

## Error handling & logging
Each request is isolated; a transport error is classified `ERROR` and the scan
continues. Bad usage (missing `{id}`, no ID source, non-local target, failed
login) returns exit code `3` with a clear log message rather than a traceback.
