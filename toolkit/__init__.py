"""fittrack_sec - Week 9 custom API security automation toolkit.

Modules:
    core             shared client, logging, safety guard
    api_automation   script 1: authenticated interaction automation
    header_audit     script 2: security header auditor
    idor_scanner     script 3: IDOR/BOLA scanner over an ID list

Run a script with:  python -m toolkit.<module> --help
"""
__all__ = ["core", "api_automation", "header_audit", "idor_scanner"]
