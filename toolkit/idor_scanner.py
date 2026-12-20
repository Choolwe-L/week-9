#!/usr/bin/env python3
"""Script 3 - IDOR / BOLA scanner.

Purpose
-------
Automate the IDOR testing done by hand in Weeks 7-8. Given an endpoint template
with an `{id}` placeholder and a list of candidate IDs, authenticate as a
low-privilege account and request each object, classifying the result as:

    ACCESSIBLE  - 2xx: the object was returned (potential IDOR if not owned)
    DENIED      - 401/402/403: access correctly refused
    ABSENT      - 404: no such object
    ERROR       - transport/5xx

A "potential IDOR" is any ACCESSIBLE object the caller is not expected to own.
Expected-owned IDs can be passed with --owned so they are excluded from the
finding count, keeping the signal clean.

Usage
-----
    python -m toolkit.idor_scanner --endpoint "/api/v1/plans/{id}" --ids payloads/ids.txt
    python toolkit/idor_scanner.py -e "/api/v1/classes/{id}" --range 1-5 --owned 1

Options
    --target URL        base URL (default $TARGET; local only)
    -e, --endpoint T    endpoint template containing '{id}' (required)
    --ids FILE          payload file of IDs (one per line, '#' comments ok)
    --range A-B         inclusive numeric range as an alternative to --ids
    --user NAME         account to authenticate as (default bob)
    --version v1|v2     API version (inferred from the endpoint if it contains it)
    --owned CSV         comma-separated IDs the user legitimately owns (excluded)
    -o, --output F      JSON report to evidence/F.json
    -v, --verbose       debug logging

Exit codes: 0 no potential IDOR · 2 potential IDOR found · 3 usage/safety error.
"""
from __future__ import annotations

import argparse
import sys

from . import core
from .core import FitTrackClient, SafetyError


def classify(status: int | None) -> str:
    if status is None:
        return "ERROR"
    if 200 <= status < 300:
        return "ACCESSIBLE"
    if status in (401, 402, 403):
        return "DENIED"
    if status == 404:
        return "ABSENT"
    return "ERROR"


def expand_ids(args) -> list[str]:
    if args.range:
        lo, hi = args.range.split("-", 1)
        return [str(i) for i in range(int(lo), int(hi) + 1)]
    if args.ids:
        return core.load_lines(args.ids)
    raise ValueError("provide --ids FILE or --range A-B")


def run(client: FitTrackClient, endpoint: str, ids: list[str],
        owned: set[str]) -> dict:
    log = core.LOG
    probes = []
    for oid in ids:
        path = endpoint.replace("{id}", str(oid))
        resp = client.get(path, auth=True)
        verdict = classify(resp.status)
        potential = verdict == "ACCESSIBLE" and str(oid) not in owned
        probes.append({"id": oid, "path": path, "status": resp.status,
                       "verdict": verdict, "potential_idor": potential,
                       "snippet": core_snippet(resp.body)})
        log.info("id=%-4s %-10s %-11s %s", oid, resp.status, verdict,
                 "<-- potential IDOR" if potential else "")
    findings = [p for p in probes if p["potential_idor"]]
    return {"endpoint": endpoint, "version": client.version, "tested": len(probes),
            "accessible": sum(p["verdict"] == "ACCESSIBLE" for p in probes),
            "potential_idor": len(findings), "owned_excluded": sorted(owned),
            "probes": probes}


def core_snippet(body, n: int = 120) -> str:
    import json as _json
    s = _json.dumps(body) if isinstance(body, (dict, list)) else str(body)
    return s if len(s) <= n else s[:n] + "..."


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Scan an endpoint for IDOR/BOLA over an ID list.")
    p.add_argument("--target", default=None)
    p.add_argument("-e", "--endpoint", required=True, help="template with '{id}'")
    p.add_argument("--ids", default=None, help="payload file of IDs")
    p.add_argument("--range", default=None, help="inclusive numeric range A-B")
    p.add_argument("--user", default="bob")
    p.add_argument("--version", default=None, choices=["v1", "v2"])
    p.add_argument("--owned", default="", help="CSV of IDs the user owns (excluded)")
    p.add_argument("-o", "--output", default="idor_scan_results")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    core.setup_logging("idor_scanner", args.verbose)
    if "{id}" not in args.endpoint:
        core.LOG.error("--endpoint must contain the '{id}' placeholder")
        return 3
    version = args.version or ("v2" if "/v2/" in args.endpoint else "v1")
    try:
        client = FitTrackClient(args.target, version=version)
        ids = expand_ids(args)
    except SafetyError as e:
        core.LOG.error("%s", e)
        return 3
    except ValueError as e:
        core.LOG.error("%s", e)
        return 3
    if not client.health():
        core.LOG.error("target %s not reachable", client.base)
        return 3
    try:
        client.login(args.user)
    except RuntimeError as e:
        core.LOG.error("%s", e)
        return 3
    owned = {x.strip() for x in args.owned.split(",") if x.strip()}
    report = run(client, args.endpoint, ids, owned)
    if args.output:
        core.save_json(args.output, report)
    print(f"[+] {report['potential_idor']} potential IDOR of {report['tested']} "
          f"objects on {args.endpoint}")
    return 0 if report["potential_idor"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
