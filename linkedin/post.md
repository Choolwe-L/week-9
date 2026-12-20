# LinkedIn post — Week 9

![Week 9 card](week-9-card.png)

📍 **Week 9 — Custom Scripting for API Security Automation**

What do you do after finding bugs by hand? Automate so you can find them again in one command. 🐍

Week 9 was about building tooling. I wrote **`fittrack_sec`** — a small, auditable Python toolkit (built on `requests`) of three documented security scripts sharing one core client:

🔹 **API automation** — login + profile retrieval + read flows (and the auth building block for the rest)
🔹 **Security-header auditor** — checks HSTS, X-Content-Type-Options, CSP, cache and CORS, and grades PASS/WEAK/FAIL (v1 FAILs, hardened v2 PASSes)
🔹 **IDOR scanner** — sweeps an endpoint over a list of IDs and flags objects a user shouldn't reach (v1 exposed 3/6 plans; v2 only the public one)

Every script is a proper CLI with structured logging, retries, timeouts, meaningful exit codes, and a loopback-only safety guard. Manual testing finds the first bug; automation turns the re-test into a gate.

#SecurityAutomation #Python #APISecurity #DevSecOps #OWASP #CyberSecurity
