#!/usr/bin/env python3
"""Run every Week 9 script in sequence against the local lab and collect
evidence. Convenience wrapper; each script is also runnable on its own.

    python toolkit/run_all.py            # from the repo root
"""
import os
import sys

# Allow running as `python toolkit/run_all.py` from the repo root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from toolkit import api_automation, header_audit, idor_scanner


def main() -> int:
    rc = 0
    print("#" * 64, "\n# 1. API interaction automation (login + profile)\n", "#" * 64)
    api_automation.main(["--user", "bob", "--version", "v1"])

    print("\n" + "#" * 64, "\n# 2. Security header audit (v1 vs v2)\n", "#" * 64)
    header_audit.main(["--version", "both"])

    print("\n" + "#" * 64, "\n# 3. IDOR scan: workout plans on v1 (bob owns none)\n", "#" * 64)
    idor_scanner.main(["-e", "/api/v1/plans/{id}", "--ids", "payloads/ids.txt",
                       "--user", "bob", "-o", "idor_scan_v1_plans"])

    print("\n" + "#" * 64, "\n# 4. IDOR scan: same endpoint on hardened v2\n", "#" * 64)
    idor_scanner.main(["-e", "/api/v2/plans/{id}", "--ids", "payloads/ids.txt",
                       "--user", "bob", "-o", "idor_scan_v2_plans"])
    print("\n[+] Week 9 toolkit run complete; see evidence/.")
    return rc


if __name__ == "__main__":
    sys.exit(main())
