# `api_automation.py` — API interaction automation

## Purpose
Automate the basic authenticated workflow against the FitTrack API with the
`requests` library, and provide the reusable authentication building block
(`core.FitTrackClient`) that the other two scripts depend on. It:

1. health-checks the target,
2. logs in and stores the bearer token,
3. retrieves the caller's profile (`GET /users/me`),
4. reads the leaderboard and a workout detail,

printing a verdict per step and writing a JSON transcript to `evidence/`.

It serves as both a **smoke test** (is the API up and responding correctly?)
and a **demonstration** of clean API automation: session reuse, retries with
backoff, timeouts, structured results and a loopback-only safety guard.

## Usage
```bash
# from the repo root, with the lab API running (see repo README)
python -m toolkit.api_automation --help
python -m toolkit.api_automation --user bob   --version v1
python -m toolkit.api_automation --user alice --version v2 --verbose
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--target URL` | `$TARGET` or `http://127.0.0.1:5000` | base URL (**localhost only**) |
| `--user NAME` | `bob` | lab account to log in as |
| `--password PW` | from lab creds | override the password |
| `--version v1\|v2` | `v1` | which API to drive |
| `-o, --output F` | `api_automation_results` | JSON evidence filename |
| `-v, --verbose` | off | DEBUG console logging |

**Exit codes:** `0` all steps ok · `2` a step failed · `3` safety/connection error.

## Output
- Console: one line per step, e.g. `[ok ] get_profile -> 200 (1ms)`.
- `evidence/api_automation_results.json`: the full transcript (status, timing,
  bodies, `all_ok`).
- `evidence/api_automation.log`: DEBUG log file (per request).

## Error handling & logging
- All I/O goes through `FitTrackClient.request`, which **retries** transient
  `requests` exceptions with exponential backoff and enforces a **timeout**.
- A failed login raises `RuntimeError`; connection/safety problems return exit
  code `3` instead of a traceback.
- Logging is configured by `core.setup_logging`: INFO to stderr, DEBUG to a
  per-script file under `evidence/`.
