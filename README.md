# VulnSight

### Website Security Assessment & Risk Intelligence Platform

VulnSight is a Python Flask-based web security assessment platform designed to help identify common website security weaknesses, analyse risks, and generate detailed security reports.

It combines passive security checks, risk scoring, interactive analytics, scan history, and optional OWASP ZAP integration in one dashboard.

## Key Features

- **Website Security Assessment** – Analyse website security configurations and common weaknesses.
- **Security Header Analysis** – Check important HTTP security headers.
- **HTTPS & TLS Checks** – Review HTTPS configuration and TLS certificate information.
- **Cookie Security Analysis** – Examine cookie security attributes.
- **Risk Intelligence** – Assign risk scores, severity levels, and A–F security grades.
- **Interactive Dashboard** – View scan results and security statistics.
- **Analytics** – Explore risk trends and compare scan results.
- **PDF Reports** – Generate downloadable security assessment reports.
- **Scan History** – Maintain records of previous assessments.
- **OWASP ZAP Integration** – Optional baseline scan integration using Docker.
- **Demo Mode** – Explore the platform using clearly labelled demonstration data.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Web application framework |
| SQLite | Database |
| HTML, CSS, JavaScript | Frontend |
| ReportLab | PDF report generation |
| OWASP ZAP | Optional security assessment integration |
| Docker | ZAP container execution |
| Pytest | Automated testing |

## Installation & Setup

### Requirements

- Windows 11
- Python
- Git
- Docker Desktop (optional, for OWASP ZAP integration)

### Run the Project

Clone the repository:

```powershell
git clone https://github.com/ankitajagtapwork-collab/VulnSight.git
```

Navigate into the project directory:

```powershell
cd VulnSight
```

Start the application:

```powershell
.\start.ps1
```

Open your browser:

```text
http://127.0.0.1:5000
```

Create an account and start exploring the dashboard.

## Run Automated Tests

```powershell
.\run_tests.ps1
```

## Security & Responsible Use

VulnSight is designed for authorised security assessments.

- Only assess websites you own or have explicit permission to test.
- The built-in scanner uses passive GET requests.
- Private, loopback, and internal network addresses are blocked.
- Redirects are revalidated.
- The application does not perform exploitation, payload injection, or credential testing.

## Documentation

Additional project documentation is available in the `docs` directory:

- `PROJECT_REPORT.md`
- `RISK_METHODOLOGY.md`

## Project

**Name:** VulnSight

**Category:** Cybersecurity | Web Security | Vulnerability Assessment

**Repository:** https://github.com/ankitajagtapwork-collab/VulnSight

---

*VulnSight — Making Website Security Easier to Understand.*