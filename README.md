# SECURESCAN AI

**Automated Web Application Vulnerability Assessment & Risk Intelligence**

A Flask platform that performs safe, passive security assessments of websites you own or are authorised to test,
prioritises the findings with a transparent risk model, stores history in SQLite and produces PDF audit reports.

## Quick start (Windows 11, PowerShell)

```powershell
cd $HOME\SecureScanAI
.\start.ps1
```

Open http://127.0.0.1:5000, create an account (the first account becomes the administrator) and add a target.

## Features

- Authentication with hashed passwords, CSRF protection and protected routes
- URL analysis: HTTPS, response and redirects, security headers, cookies, TLS certificate, server disclosure, security.txt
- SSRF protection: private, loopback and internal addresses blocked; redirects re-validated; timeouts and size limits
- Transparent risk scoring, A-F grade and remediation urgency for every finding
- Dashboard, analytics, scan history, comparison of scans, target management, audit log
- PDF audit reports (ReportLab)
- Demo mode with clearly labelled DEMO DATA
- Optional OWASP ZAP baseline import (needs Docker Desktop)

## Tests

```powershell
.\run_tests.ps1
```

## Safety

Only passive GET requests are sent. There is no exploitation, payload injection or credential testing.
Only scan websites you own or have explicit written permission to test.

## Documentation

See the `docs` folder: `PROJECT_REPORT.md` and `RISK_METHODOLOGY.md`.