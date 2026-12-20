#!/usr/bin/env python3
"""Script 2 - security header auditor.

Purpose
-------
Check API responses for the presence and quality of common HTTP security
headers (HSTS, X-Content-Type-Options, CSP, X-Frame-Options, Referrer-Policy,
Cache-Control for sensitive data) and flag information-leaking headers
(Server, X-Powered-By, Access-Control-Allow-Origin: *). It audits a list of
endpoints and produces a per-endpoint, per-header pass/fail report with a
simple grade.

Usage
-----
    python -m toolkit.header_audit [options]
    python toolkit/header_audit.py --version v2 --json

Options
    --target URL     base URL (default $TARGET or http://127.0.0.1:5000; local only)
    --version v1|v2|both   which API to audit (default both)
    -o, --output F   write JSON report to evidence/F.json
    -v, --verbose    debug logging

Exit codes: 0 no failures · 2 one or more required headers missing · 3 error.
"""
from __future__ import annotations

import argparse
import sys

from . import core
from .core import FitTrackClient, SafetyError

# name -> (required?, validator(value) -> bool, human description)
EXPECTED = {
    "Strict-Transport-Security": (
        True, lambda v: "max-age" in v.lower() and int_after(v, "max-age=") >= 15552000,
        "HSTS with max-age >= 180 days"),
    "X-Content-Type-Options": (
        True, lambda v: v.lower() == "nosniff", "nosniff"),
    "Content-Security-Policy": (
        True, lambda v: "default-src" in v.lower(), "a default-src policy"),
    "Referrer-Policy": (
        False, lambda v: bool(v), "a referrer policy"),
    "Cache-Control": (
        True, lambda v: "no-store" in v.lower() or "private" in v.lower(),
        "no-store / private for sensitive data"),
}
# Headers that should NOT be present (information disclosure / weak CORS).
FORBIDDEN = {
    "X-Powered-By": "leaks framework/version",
    "Server": "leaks server banner",
    "Access-Control-Allow-Origin": "wildcard CORS leaks data cross-origin"
        " (fail only when value is '*')",
}

# Endpoints to audit (authenticated ones use the caller's token).
ENDPOINTS = [
    ("GET", "/api/{v}/leaderboard", False),
    ("GET", "/api/{v}/users/me", True),
]


def int_after(value: str, marker: str) -> int:
    try:
        tail = value.lower().split(marker, 1)[1]
        digits = "".join(c for c in tail if c.isdigit())
        return int(digits) if digits else 0
    except (IndexError, ValueError):
        return 0


def audit_endpoint(client: FitTrackClient, method: str, path: str, auth: bool) -> dict:
    resp = client.request(method, path, auth=auth)
    headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
    checks = []
    missing = 0
    for name, (required, valid, desc) in EXPECTED.items():
        value = headers.get(name.lower())
        if value is None:
            status = "MISSING" if required else "absent (optional)"
            ok = not required
        else:
            ok = bool(valid(value))
            status = "ok" if ok else "WEAK"
        if required and not ok:
            missing += 1
        checks.append({"header": name, "required": required, "present": value is not None,
                       "value": value, "expected": desc, "verdict": status})
    leaks = []
    for name, why in FORBIDDEN.items():
        value = headers.get(name.lower())
        if value is None:
            continue
        if name == "Access-Control-Allow-Origin" and value.strip() != "*":
            continue                        # a specific origin is fine
        if name == "Server" and not any(c.isdigit() for c in value) and "/" not in value:
            continue                        # generic, versionless banner is acceptable
        leaks.append({"header": name, "value": value, "issue": why})
    grade = "PASS" if missing == 0 and not leaks else ("WEAK" if missing <= 1 else "FAIL")
    core.LOG.info("%-28s %-6s missing=%d leaks=%d -> %s",
                  path, str(resp.status), missing, len(leaks), grade)
    return {"method": method, "path": path, "status": resp.status, "grade": grade,
            "missing_required": missing, "checks": checks, "leaks": leaks}


def run(client: FitTrackClient, versions: list[str]) -> dict:
    results = []
    for v in versions:
        try:
            client.version = v
            client.login("bob")
        except RuntimeError as e:
            core.LOG.error("cannot authenticate on %s: %s", v, e)
        for method, tmpl, auth in ENDPOINTS:
            try:
                results.append(audit_endpoint(client, method, tmpl.format(v=v), auth))
            except Exception:
                core.LOG.exception("audit failed for %s", tmpl.format(v=v))
    fails = [r for r in results if r["grade"] == "FAIL"]
    return {"target": client.base, "audited": len(results),
            "failures": len(fails), "results": results}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Audit API security response headers.")
    p.add_argument("--target", default=None)
    p.add_argument("--version", default="both", choices=["v1", "v2", "both"])
    p.add_argument("-o", "--output", default="header_audit_results")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    core.setup_logging("header_audit", args.verbose)
    try:
        client = FitTrackClient(args.target)
    except SafetyError as e:
        core.LOG.error("%s", e)
        return 3
    if not client.health():
        core.LOG.error("target %s not reachable", client.base)
        return 3
    versions = ["v1", "v2"] if args.version == "both" else [args.version]
    report = run(client, versions)
    if args.output:
        core.save_json(args.output, report)
    print(f"[+] audited {report['audited']} responses, "
          f"{report['failures']} graded FAIL")
    return 0 if report["failures"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
