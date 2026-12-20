"""fittrack_sec toolkit - shared core (Week 9).

A small, reusable foundation for the Week 9 security scripts:

  * `setup_logging()` - consistent console + file logging for every script.
  * `FitTrackClient`   - a thin, safe wrapper over `requests.Session` with
    retries, timeouts, a loopback-only guard, login/profile helpers and
    structured return values.
  * `SafetyError`      - raised when a non-local target is supplied.

Everything is intentionally dependency-light (only `requests`) so the scripts
are easy to read and audit.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

LOG = logging.getLogger("fittrack_sec")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVIDENCE_DIR = os.path.join(ROOT, "evidence")
PAYLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "payloads")
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}

# Lab test accounts (fake). `bob` is the low-privilege attacker account.
CREDS = {
    "admin": "Adm1n!FitTrack",
    "alice": "alicepass123",
    "bob": "b0bRuns5k",
    "coach_carla": "C4rlaCoach!",
}


class SafetyError(RuntimeError):
    """Raised when a script is pointed at a non-loopback target."""


def setup_logging(name: str, verbose: bool = False) -> logging.Logger:
    """Configure root logging once: INFO (or DEBUG) to stderr, DEBUG to file."""
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    logfile = os.path.join(EVIDENCE_DIR, f"{name}.log")
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    # Avoid duplicate handlers if a script is imported more than once.
    if not any(getattr(h, "_fittrack", False) for h in root.handlers):
        console = logging.StreamHandler(sys.stderr)
        console.setLevel(logging.DEBUG if verbose else logging.INFO)
        console.setFormatter(logging.Formatter("%(levelname)-7s %(name)s: %(message)s"))
        console._fittrack = True            # type: ignore[attr-defined]
        fileh = logging.FileHandler(logfile, mode="w")
        fileh.setLevel(logging.DEBUG)
        fileh.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)-7s %(name)s %(message)s"))
        fileh._fittrack = True              # type: ignore[attr-defined]
        root.addHandler(console)
        root.addHandler(fileh)
    LOG.debug("logging to %s", logfile)
    return logging.getLogger(name)


def require_local(url: str) -> str:
    """Return a cleaned base URL or raise SafetyError for non-local hosts."""
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        raise SafetyError(
            f"refusing to run against non-local target '{host}'. "
            "These scripts are authorised for the local lab only.")
    return url.rstrip("/")


@dataclass
class Response:
    """A normalised HTTP result the scripts can reason about."""
    method: str
    url: str
    status: int | None
    elapsed_ms: int
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300


class FitTrackClient:
    """Reusable API client with retries, timeouts and a loopback guard."""

    def __init__(self, base_url: str | None = None, *, version: str = "v1",
                 timeout: float = 15.0, retries: int = 2, verify_tls: bool = False):
        self.base = require_local(base_url or os.environ.get(
            "TARGET", "http://127.0.0.1:5000"))
        self.version = version
        self.timeout = timeout
        self.retries = retries
        self.verify_tls = verify_tls
        self.token: str | None = None
        self.session = requests.Session()
        self.session.trust_env = False      # never use an outbound proxy for the lab
        if not verify_tls:
            requests.packages.urllib3.disable_warnings()  # self-signed lab cert

    # -- low level ---------------------------------------------------------- #
    def request(self, method: str, path: str, *, auth: bool = False,
                headers: dict | None = None, **kw) -> Response:
        url = path if path.startswith("http") else f"{self.base}{path}"
        headers = dict(headers or {})
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        last_exc: Exception | None = None
        for attempt in range(1, self.retries + 2):
            t0 = time.perf_counter()
            try:
                r = self.session.request(method, url, timeout=self.timeout,
                                         headers=headers, verify=self.verify_tls, **kw)
                elapsed = int((time.perf_counter() - t0) * 1000)
                try:
                    body = r.json()
                except ValueError:
                    body = r.text[:1000]
                LOG.debug("%s %s -> %s (%dms)", method, url, r.status_code, elapsed)
                return Response(method, url, r.status_code, elapsed,
                                dict(r.headers), body)
            except requests.RequestException as e:
                last_exc = e
                LOG.warning("%s %s failed (attempt %d/%d): %s",
                            method, url, attempt, self.retries + 1, e)
                time.sleep(min(2 ** (attempt - 1) * 0.25, 2.0))
        return Response(method, url, None, 0, error=str(last_exc))

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        return self.request("POST", path, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)

    # -- high level helpers ------------------------------------------------- #
    def health(self) -> bool:
        return self.get("/health").ok

    def login(self, username: str, password: str | None = None) -> str:
        """Authenticate and store the bearer token. Returns the token."""
        password = password if password is not None else CREDS.get(username, "")
        r = self.post(f"/api/{self.version}/login",
                      json={"username": username, "password": password})
        if not r.ok or not isinstance(r.body, dict) or "token" not in r.body:
            raise RuntimeError(f"login as {username!r} failed: "
                               f"{r.status} {r.error or r.body}")
        self.token = r.body["token"]
        LOG.info("authenticated as %s on %s", username, self.version)
        return self.token

    def profile(self) -> Response:
        """Retrieve the current user's profile (requires a prior login)."""
        return self.get(f"/api/{self.version}/users/me", auth=True)

    def reset_lab(self) -> bool:
        return self.post("/lab/reset").ok


def save_json(name: str, data: Any) -> str:
    """Write a JSON evidence artefact and return its path."""
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    path = os.path.join(EVIDENCE_DIR, name if name.endswith(".json") else f"{name}.json")
    payload = {"generated": datetime.now(timezone.utc).isoformat(), "data": data}
    with open(path, "w") as f:
        json.dump(payload, f, indent=2, default=str)
    LOG.info("evidence written to %s", os.path.relpath(path, ROOT))
    return path


def load_lines(path: str) -> list[str]:
    """Load a payload file (ignoring blanks and '#' comments).

    Resolves a non-absolute path against, in order: the current directory, the
    toolkit `payloads/` directory, and its basename there - so both
    `--ids ids.txt` and `--ids payloads/ids.txt` work from the repo root.
    """
    candidates = [path, os.path.join(PAYLOAD_DIR, path),
                  os.path.join(PAYLOAD_DIR, os.path.basename(path))]
    for cand in candidates:
        if os.path.exists(cand):
            with open(cand) as f:
                return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    raise FileNotFoundError(f"payload file not found: {path} "
                            f"(looked in cwd and {PAYLOAD_DIR})")
