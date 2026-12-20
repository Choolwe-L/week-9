#!/usr/bin/env python3
"""Script 1 - API interaction automation.

Purpose
-------
Automate the basic authenticated workflow against the FitTrack API using the
`requests` library: health-check, log in, retrieve the caller's profile, list
their workouts and exercise a couple of read endpoints. It doubles as a smoke
test (is the API up and behaving?) and as the authentication building block the
other Week 9 scripts reuse via `core.FitTrackClient`.

Usage
-----
    python -m toolkit.api_automation [options]
    python toolkit/api_automation.py --user alice --version v2 --json

Options
    --target URL     base URL (default $TARGET or http://127.0.0.1:5000; local only)
    --user NAME      lab account to log in as (default bob)
    --password PW    password (default: looked up from the lab creds)
    --version v1|v2  API version to drive (default v1)
    -o, --output F   write the JSON transcript to evidence/F.json
    -v, --verbose    debug logging

Exit codes: 0 all steps ok · 2 a step failed · 3 safety/connection error.
"""
from __future__ import annotations

import argparse
import sys

from . import core
from .core import FitTrackClient, SafetyError


def run(client: FitTrackClient, user: str, password: str | None) -> dict:
    log = core.LOG
    steps: list[dict] = []

    def record(name, resp, note=""):
        steps.append({"step": name, "status": resp.status, "ok": resp.ok,
                      "elapsed_ms": resp.elapsed_ms, "note": note,
                      "body": resp.body if isinstance(resp.body, (dict, list)) else str(resp.body)[:300]})
        flag = "ok " if resp.ok else "ERR"
        log.info("[%s] %-22s -> %s (%dms) %s", flag, name, resp.status, resp.elapsed_ms, note)

    # 1. health
    if not client.health():
        raise ConnectionError(f"target {client.base} is not healthy")
    log.info("target %s healthy", client.base)

    # 2. login (stores token on the client)
    client.login(user, password)
    steps.append({"step": "login", "status": 200, "ok": True,
                  "note": f"token len={len(client.token or '')}"})

    # 3. retrieve profile
    record("get_profile", client.profile(), "GET /users/me")

    # 4. list my workouts (derive ids from the profile view where possible)
    record("leaderboard", client.get(f"/api/{client.version}/leaderboard"),
           "GET /leaderboard")
    record("workout_detail", client.get(f"/api/{client.version}/workouts/1", auth=True),
           "GET /workouts/1")

    ok = all(s.get("ok") for s in steps)
    summary = {"target": client.base, "version": client.version, "user": user,
               "steps": steps, "all_ok": ok}
    return summary


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Automate basic FitTrack API interactions.")
    p.add_argument("--target", default=None, help="base URL (local only)")
    p.add_argument("--user", default="bob", help="lab account (default bob)")
    p.add_argument("--password", default=None, help="password (default from lab creds)")
    p.add_argument("--version", default="v1", choices=["v1", "v2"])
    p.add_argument("-o", "--output", default="api_automation_results")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    log = core.setup_logging("api_automation", args.verbose)
    try:
        client = FitTrackClient(args.target, version=args.version)
    except SafetyError as e:
        log.error("%s", e)
        return 3
    try:
        summary = run(client, args.user, args.password)
    except (ConnectionError, RuntimeError) as e:
        log.error("automation aborted: %s", e)
        return 3
    except Exception:                       # unexpected - log with traceback
        log.exception("unexpected failure")
        return 2
    if args.output:
        core.save_json(args.output, summary)
    print(f"[+] {sum(s.get('ok') for s in summary['steps'])}/{len(summary['steps'])} "
          f"steps ok on {args.version}")
    return 0 if summary["all_ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
