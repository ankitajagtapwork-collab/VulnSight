# SECURESCAN AI: Project Report

*Design and Development of an Automated Web Application Vulnerability Assessment and Risk Prioritisation Platform*

## 1. Project abstract

SECURESCAN AI is a web-based platform that assesses the externally observable security posture of a website from its
URL. It performs passive, non-destructive checks (transport security, TLS certificate, security headers, cookie
attributes, information disclosure and security.txt), calculates a transparent risk score for each finding, ranks the
findings by priority, stores every assessment in SQLite and generates professional PDF reports. It is built with
Python, Flask, SQLAlchemy, Bootstrap 5, Chart.js and ReportLab.

## 2. Introduction

Web applications are a primary target for attackers, and many weaknesses are simple misconfigurations. Small
organisations often lack tools that explain findings clearly and prioritise them. This project provides an
accessible assessment tool with explainable scoring and safe-by-design networking.

## 3. Problem statement

Manual review of headers, cookies and certificates is slow and inconsistent, commercial scanners are expensive and
complex, and raw tool output rarely explains why an issue matters or what to fix first.

## 4. Objectives

1. Build a URL-based assessment engine using safe, passive checks.
2. Record real evidence for every finding and separate confirmed observations from potential weaknesses.
3. Prioritise findings with a documented, transparent risk model.
4. Prevent misuse through authorisation checks and SSRF protection.
5. Store history, compare scans and visualise trends.
6. Produce a professional PDF audit report.

## 5. Existing system

Existing options include manual inspection with browser tools, command-line utilities, open-source scanners such as
OWASP ZAP and commercial platforms. Manual review is inconsistent, ZAP requires expertise to interpret, and commercial
tools are costly.

## 6. Proposed system

SECURESCAN AI automates a defined set of safe checks, explains each finding in plain language, ranks findings with
the documented model in `docs/RISK_METHODOLOGY.md`, and manages targets, history, analytics and reporting in a single
authenticated web application. OWASP ZAP baseline results can optionally be imported.

## 7. Scope of the project

**In scope:** passive checks of public websites the user is authorised to test; reporting; history; analytics.
**Out of scope:** exploitation, brute force, injection testing, authenticated scanning, crawling entire applications,
and any internal-network scanning.

## 8. Hardware requirements

- Processor: dual-core 2 GHz or better
- Memory: 4 GB RAM minimum (8 GB recommended)
- Storage: 500 MB free
- Network: internet connection for scanning real websites and loading CDN assets

## 9. Software requirements

- Windows 11, Python 3.10 or later (the `py` launcher), PowerShell 5.1
- A modern web browser
- Python packages: Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF, email-validator, requests, ReportLab, pytest
- Optional: Docker Desktop for the OWASP ZAP integration; Visual Studio Code

## 10. Technology stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF |
| Database | SQLite |
| Frontend | HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js, Font Awesome |
| Security checks | requests, ssl, socket, ipaddress |
| Reporting | ReportLab |
| Testing | pytest |

## 11. System architecture

```mermaid
flowchart TD
    B[Browser: Bootstrap + Chart.js] --> R[Flask routes: auth, dashboard, targets, scans, analytics, reports, settings, demo]
    R --> S[Scanner engine]
    R --> K[Risk engine]
    R --> P[PDF generator]
    R --> D[(SQLite via SQLAlchemy)]
    S --> SF[safety.py: URL validation and SSRF checks]
    S --> HC[http_client.py: limited redirects, timeouts, size limit]
    S --> CK[checks.py: passive checks]
    S --> K
    R --> Z[Optional OWASP ZAP via Docker]
```

## 12. Data flow diagram

```mermaid
flowchart LR
    U[User] -->|URL and authorisation| V[Validate URL and resolve DNS]
    V -->|public IPs only| F[Fetch headers, TLS, security.txt]
    F --> C[Run checks]
    C --> Q[Score and rank findings]
    Q --> DB[(SQLite)]
    DB --> DASH[Dashboard and analytics]
    DB --> PDF[PDF report]
    DASH --> U
    PDF --> U
```

## 13. Use case diagram

```mermaid
flowchart LR
    User((User)) --> UC1[Register and sign in]
    User --> UC2[Manage authorised targets]
    User --> UC3[Analyse a website]
    User --> UC4[View findings and filter]
    User --> UC5[Compare scans]
    User --> UC6[View analytics]
    User --> UC7[Download PDF report]
    User --> UC8[Load demo data]
    Admin((Administrator)) --> UC9[View all audit logs]
    Admin --> UC1
```

## 14. Database ER diagram

```mermaid
erDiagram
    USERS ||--o{ TARGETS : owns
    USERS ||--o{ SCANS : runs
    USERS ||--o{ AUDIT_LOGS : generates
    TARGETS ||--o{ SCANS : assessed_by
    SCANS ||--o{ SCAN_FINDINGS : contains
    VULNERABILITIES ||--o{ SCAN_FINDINGS : classifies
    USERS { int id PK string username string email string password_hash string role }
    TARGETS { int id PK int owner_id FK string name string url bool authorised }
    SCANS { int id PK int user_id FK int target_id FK string status float overall_risk string grade bool is_demo }
    VULNERABILITIES { int id PK string key string title string category }
    SCAN_FINDINGS { int id PK int scan_id FK int vulnerability_id FK string severity float risk_score string observation string source }
    AUDIT_LOGS { int id PK int user_id FK string action string detail datetime created_at }
```

## 15. Module descriptions

1. **Authentication**: registration, login, logout, hashed passwords (Werkzeug), CSRF protection, role field (user/admin), profile page.
2. **Dashboard**: statistics and charts computed from stored scans; real and demo data are separate.
3. **Website URL analysis**: URL form, profile selection, authorisation confirmation, progress overlay, results page.
4. **Vulnerability detection engine**: modular checks in `app/scanner/checks.py`.
5. **Risk prioritisation engine**: `app/risk.py`.
6. **Detailed results**: finding ID, category, severity, score, description, evidence, impact, remediation, timestamp, status, filtering and sorting.
7. **Risk analytics**: distribution, per-site comparison, score comparison, trend, common weaknesses, activity.
8. **Scan history**: stored scans, comparison of two scans, deletion of own scans.
9. **PDF report generator**: `app/reports/pdf.py`.
10. **Target management**: add, edit, remove targets with an authorisation confirmation.
11. **Audit logging and settings**: activity, scan start/finish and error logs; profile and scan limits.

## 16. Implementation details

- **Safe networking**: `normalise_url` accepts only http/https, rejects embedded credentials and unusual ports. `resolve_public` resolves the host and rejects any non-public address (loopback, private, link-local, multicast, IPv4-mapped IPv6). `safe_get` follows redirects manually (maximum 5), re-validating each hop, with a timeout and a 64 KB body limit.
- **TLS**: the certificate is read with the standard `ssl` module by connecting to the already-validated IP address; verification errors become findings.
- **Checks**: HTTPS, CSP, HSTS, X-Content-Type-Options, framing protection, Referrer-Policy, Permissions-Policy, CORS wildcard, cookie Secure/HttpOnly/SameSite, certificate validity and expiry, server and technology disclosure, security.txt.
- **Scoring**: see `docs/RISK_METHODOLOGY.md`.
- **Persistence**: SQLAlchemy models with foreign keys, relationships, timestamps and indexes; the database is created automatically at first start.
- **Rate limiting**: 20 scans per hour per user (configurable in `config.py`).
- **Application hardening**: security headers on every response (CSP, X-Frame-Options, nosniff, Referrer-Policy), CSRF tokens, ownership checks on every scan and target.

## 17. Testing methodology

Automated tests use pytest and are in the `tests` folder. Network-dependent behaviour is tested with simulated responses so the tests run offline.

| Test file | What it verifies |
|---|---|
| `test_safety.py` | invalid URLs, private/loopback address blocking |
| `test_risk.py` | classification bands, score formula, grading, ranking |
| `test_checks_and_engine.py` | header/cookie/TLS/disclosure checks, unreachable site, blocked targets |
| `test_app.py` | database creation, authentication, protected routes, scan flow, history, dashboard statistics, ownership, audit log |
| `test_part3.py` | PDF generation, demo data labelling, analytics pages, ZAP parsing and import |

Run the tests with `.\run_tests.ps1` and record the actual output in section 18.

## 18. Results and screenshots

Results must be recorded from your own runs; none are claimed here.

1. Run `.\run_tests.ps1` and paste the final summary line here: `________`
2. Capture these screenshots from the running application and insert them:

| Screenshot | Page |
|---|---|
| Login and registration | `/login`, `/register` |
| Dashboard with demo data | `/dashboard?scope=demo` |
| Analyse Website form and progress overlay | `/scans/new` |
| Scan results with an expanded finding | `/scans/<id>` |
| Scan comparison | `/scans/compare` |
| Risk analytics | `/analytics/` |
| PDF report pages | downloaded report |
| Audit log | `/settings/logs` |

## 19. Advantages

- Safe by design (passive checks, SSRF protection, authorisation confirmation)
- Evidence-based findings that distinguish confirmed from potential issues
- Transparent, documented risk scoring
- Works offline in demo mode; the main engine does not depend on third-party tools
- Professional reporting and historical comparison

## 20. Limitations

- Passive checks of the observed pages only; no application-logic or injection testing
- The scoring model uses expert-chosen impact and likelihood values and is not CVSS
- Scans run synchronously inside a web request, which is suitable for a single-user demonstration
- DNS rebinding between validation and connection is reduced (TLS connects to the validated IP) but not eliminated for plain HTTP requests
- The development server is used; it is not a production deployment
- OWASP ZAP integration requires Docker Desktop

## 21. Future enhancements

Background job queue for scans, scheduled re-scans with email alerts, more checks (CSP quality analysis, cookie prefixes, mixed content), CVE lookup for disclosed versions, role-based team workspaces, and production deployment behind a reverse proxy.

## 22. Conclusion

SECURESCAN AI delivers a working, modular platform that performs real passive assessments, ranks findings with an
explainable model and presents them through a dashboard, analytics and professional reports, while enforcing
safeguards against misuse.

## 23. References

1. OWASP Foundation, *OWASP Top 10* and *OWASP Secure Headers Project*, owasp.org
2. OWASP ZAP, *Baseline Scan*, zaproxy.org
3. RFC 9116, *A File Format to Aid in Security Vulnerability Disclosure* (security.txt)
4. RFC 6797, *HTTP Strict Transport Security (HSTS)*
5. RFC 6265, *HTTP State Management Mechanism* (cookies)
6. W3C, *Content Security Policy Level 3*
7. NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*
8. FIRST, *Common Vulnerability Scoring System (CVSS)*, first.org (cited to distinguish the custom model)
9. Flask, SQLAlchemy and ReportLab official documentation

## 24. Installation instructions

1. Install Python 3.10 or later from python.org (tick "py launcher").
2. Run `part1.ps1`, `part2.ps1`, then `part3.ps1` in PowerShell using `powershell -ExecutionPolicy Bypass -File .\partN.ps1`.
3. Start the application with `.\start.ps1` in the project folder and open http://127.0.0.1:5000.

## 25. User manual

1. **Register**: create an account; the first account is the administrator.
2. **Add a target**: Targets, Add target, enter the URL, tick the authorisation box, save.
3. **Run an assessment**: click Assess beside a target, or open Analyse Website, enter a URL, choose Standard or Quick, confirm authorisation and click Analyse Website.
4. **Read the results**: the grade, overall risk and severity counts are at the top. Open a finding to see its description, evidence, impact, remediation and why it was classified that way. Use the filters to sort by severity, score or category. Mark findings open, resolved or accepted.
5. **Compare scans**: Scan History, choose a baseline and a newer scan, click Compare.
6. **Analytics**: Risk Analytics shows distribution, comparison, trends and the most common weaknesses.
7. **PDF report**: on a completed scan click Download PDF.
8. **Demo mode**: on the Dashboard choose Demo data, then Load demo data. Everything is labelled DEMO DATA.
9. **OWASP ZAP (optional)**: with Docker Desktop running, click Add ZAP scan on a real scan.
10. **Audit log**: Audit Log lists logins, scans, errors and other activity.