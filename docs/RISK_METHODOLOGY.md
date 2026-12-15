# Risk prioritisation methodology

SECURESCAN AI uses a custom, transparent model. **It is not CVSS** and must not be presented as an official score.

## Formula

```text
risk_score = Impact (1-5) x Likelihood (1-5) x 4 x Exposure x Confidence
```

| Factor | Values |
|---|---|
| Impact | 1 (minimal) to 5 (severe), fixed per check in `app/scanner/checks.py` |
| Likelihood | 1 (unlikely) to 5 (very likely), fixed per check |
| Exposure | public 1.0, limited 0.7, internal 0.4 (all scanned sites are public: 1.0) |
| Confidence | confirmed 1.0, potential 0.8 |

The maximum possible score is 100.

## Severity bands

| Band | Score |
|---|---|
| CRITICAL | 75 and above |
| HIGH | 50 to 74.9 |
| MEDIUM | 25 to 49.9 |
| LOW | 10 to 24.9 |
| INFORMATIONAL | below 10 |

## Confirmed, potential and not completed

- **Confirmed**: a directly observed fact (for example the site is served over HTTP, or a certificate failed validation).
- **Potential**: a weakness whose exploitability is not verified (for example a missing header). Confidence 0.8.
- **Not completed**: a check that could not run. It is shown but never scored.

## Worked example

Missing Content-Security-Policy: Impact 3, Likelihood 3, potential.
3 x 3 x 4 x 1.0 x 0.8 = **28.8**, which is MEDIUM.

## Overall score

- overall risk = min(100, 0.6 x highest finding score + 0.1 x sum of all other finding scores)
- security score = 100 - overall risk
- grade: A >= 90, B >= 80, C >= 70, D >= 60, otherwise F

## Remediation urgency

CRITICAL: within 24 hours. HIGH: within 7 days. MEDIUM: within 30 days. LOW: next maintenance cycle.
INFORMATIONAL: awareness only.

## Limitations of the model

The impact and likelihood values are expert judgements chosen by the project author, not measured data.
Scores compare findings within this tool; they are not comparable with CVSS or other products.