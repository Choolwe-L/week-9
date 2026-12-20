# Fitness API Security Assessment & Hardening Framework

**Internship project · JPR Solutions · Cybersecurity · Fitness & Wellness**

A 12-week project that takes a Flask-based Fitness API through a full API
security lifecycle: reconnaissance, manual and automated penetration testing,
reporting, and hardening with secure cloud deployment.

> **This repository covers Week 9 of 12** — custom Python scripting to automate
> the security checks performed by hand in earlier weeks.

---

## Week 9 — Custom Scripting for API Security Automation · *Advanced*

### The problem
Develop custom Python scripts to automate specific security checks (and to
exploit identified vulnerabilities) more efficiently and repeatably.

### What was built this week
A small, auditable toolkit — **`fittrack_sec`** — of three functional security
scripts sharing one core module (`toolkit/core.py`: a `requests`-based client
with retries, timeouts, a loopback-only guard, and consistent logging).

| # | Script | What it does |
|---|--------|--------------|
| 1 | [`toolkit/api_automation.py`](toolkit/api_automation.py) | automates login + profile retrieval + read flows (the auth building block) |
| 2 | [`toolkit/header_audit.py`](toolkit/header_audit.py) | checks responses for HSTS, `X-Content-Type-Options`, CSP, cache and CORS; grades PASS/WEAK/FAIL |
| 3 | [`toolkit/idor_scanner.py`](toolkit/idor_scanner.py) | tests an endpoint for IDOR/BOLA across a list of IDs (automates Week 7–8 by hand) |

Each script is a proper CLI (`argparse`, `--help`), configures **logging** (INFO
to console, DEBUG to `evidence/*.log`), implements **error handling** (retries,
isolated probes, meaningful exit codes) and writes **JSON evidence**.

### Deliverables (Week 9)
| Deliverable | Where |
|-------------|-------|
| A collection of 2–3 functional Python security scripts | [`toolkit/`](toolkit) (three scripts + shared core) |
| Documentation for each script (purpose, usage) | [`docs/api_automation.md`](docs/api_automation.md) · [`docs/header_audit.md`](docs/header_audit.md) · [`docs/idor_scanner.md`](docs/idor_scanner.md) |
| Evidence of the scripts running | [`evidence/`](evidence) |

---

## Repository layout

```
.
├── app/                      # local target (same lab API as Weeks 7–8)
│   ├── fitness_api.py
│   ├── db.py
│   └── requirements.txt
├── toolkit/                  # the fittrack_sec security toolkit
│   ├── core.py               # FitTrackClient, logging, safety guard, evidence saver
│   ├── api_automation.py     # script 1
│   ├── header_audit.py       # script 2
│   ├── idor_scanner.py       # script 3
│   ├── run_all.py            # runs all three against the lab
│   └── payloads/ids.txt
├── docs/                     # per-script documentation (purpose + usage)
├── evidence/                 # JSON transcripts + run log (logs are gitignored)
└── README.md
```

## Quick start

> ⚠️ **Scope & authorisation.** The target binds to `127.0.0.1` only and every
> script refuses a non-loopback target (`core.require_local`). Only use these
> techniques against systems you own or have **written permission** to test.

### 1. Run the target API
```bash
cd app
pip install -r requirements.txt
python fitness_api.py          # serves http://127.0.0.1:5000
```

### 2. Run the whole toolkit
```bash
python toolkit/run_all.py      # from the repo root, in a second terminal
```

### 3. Or run a single script
```bash
python -m toolkit.api_automation --user bob --version v1
python -m toolkit.header_audit   --version both
python -m toolkit.idor_scanner   -e "/api/v1/plans/{id}" --ids payloads/ids.txt --user bob
```
Every script supports `--help`, `--target`, `-o/--output` and `-v/--verbose`.
Override the target with `TARGET=http://127.0.0.1:5000` (must be loopback).

## What the scripts found (lab run)
- **Automation:** 4/4 interaction steps succeed on v1 and v2.
- **Headers:** v1 endpoints grade **FAIL** (4 required headers missing;
  `X-Powered-By` and wildcard CORS leaked); v2 endpoints grade **PASS**.
- **IDOR:** on `/plans/{id}` as low-privilege `bob`, v1 exposed **3/6** objects
  (incl. a premium and a draft plan); v2 exposed only the one public free plan.

Full output in [`evidence/run_all_output.txt`](evidence/run_all_output.txt).

---

*Educational security testing performed against a self-owned local target.*
