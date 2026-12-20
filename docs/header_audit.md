# `header_audit.py` — security header auditor

## Purpose
Check API responses for the presence and quality of common HTTP **security
headers**, and flag **information-leaking** headers. It audits a set of
endpoints on one or both API versions and assigns each a grade
(`PASS` / `WEAK` / `FAIL`), so the regression from v1 to the hardened v2 is
measurable.

### Headers checked (required unless noted)
| Header | Pass condition |
|--------|----------------|
| `Strict-Transport-Security` | present, `max-age` ≥ 180 days |
| `X-Content-Type-Options` | `nosniff` |
| `Content-Security-Policy` | contains a `default-src` |
| `Referrer-Policy` *(optional)* | present |
| `Cache-Control` | `no-store` or `private` (sensitive data) |

### Leaks flagged
`X-Powered-By`, a versioned `Server` banner, and `Access-Control-Allow-Origin: *`.
(A generic, versionless `Server` value and a specific CORS origin are accepted.)

## Usage
```bash
python -m toolkit.header_audit --help
python -m toolkit.header_audit --version both        # audit v1 and v2
python -m toolkit.header_audit --version v2 -v
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--target URL` | `$TARGET` or localhost | base URL (**localhost only**) |
| `--version v1\|v2\|both` | `both` | which API(s) to audit |
| `-o, --output F` | `header_audit_results` | JSON evidence filename |
| `-v, --verbose` | off | DEBUG logging |

**Exit codes:** `0` no `FAIL` grades · `2` ≥1 required header missing · `3` error.

## Result on the lab
| Endpoint | Grade | Missing | Leaks |
|----------|-------|---------|-------|
| `GET /api/v1/leaderboard` | **FAIL** | 4 | `X-Powered-By`, `ACAO: *` |
| `GET /api/v1/users/me` | **FAIL** | 4 | `X-Powered-By`, `ACAO: *` |
| `GET /api/v2/leaderboard` | **PASS** | 0 | 0 |
| `GET /api/v2/users/me` | **PASS** | 0 | 0 |

See `evidence/header_audit_results.json`.

## Error handling & logging
Each endpoint audit is wrapped so a single failure is logged (with traceback)
and the audit continues over the remaining endpoints. A login failure on one
version is logged and that version is skipped rather than aborting the run.
