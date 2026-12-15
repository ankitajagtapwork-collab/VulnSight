"""Optional OWASP ZAP baseline (passive) integration through Docker.

The main Python engine never depends on this module being usable."""
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
# ZAP risk code -> (impact, likelihood). Passive alerts are always "potential".
RISK_MAP = {3: (5, 4), 2: (3, 3), 1: (2, 2), 0: (1, 2)}


class ZapError(RuntimeError):
    pass


def zap_available():
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _clean(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html or "")).strip()


def parse_zap_report(data):
    findings = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            try:
                risk = int(alert.get("riskcode", 0))
            except (TypeError, ValueError):
                risk = 0
            impact, likelihood = RISK_MAP.get(risk, (1, 2))
            instances = alert.get("instances", [])
            uris = ", ".join(sorted({i.get("uri", "") for i in instances})[:5])
            plugin = re.sub(r"[^A-Za-z0-9_-]", "", str(alert.get("pluginid", "x")))[:40] or "x"
            findings.append({
                "key": f"zap_{plugin}",
                "title": (alert.get("name") or alert.get("alert") or "OWASP ZAP alert")[:190],
                "category": "OWASP ZAP Passive Scan",
                "description": _clean(alert.get("desc")) or "Alert reported by OWASP ZAP.",
                "evidence": f"ZAP plugin {plugin}: {len(instances)} instance(s). Examples: {uris or 'none listed'}",
                "potential_impact": f"Reported by OWASP ZAP with risk '{alert.get('riskdesc', 'unknown')}'. "
                                    "Passive alerts are unconfirmed and should be reviewed manually.",
                "remediation": _clean(alert.get("solution")) or "See the ZAP alert reference for guidance.",
                "impact": impact, "likelihood": likelihood,
                "observation": "potential", "source": "OWASP ZAP"})
    return findings


def run_zap_baseline(url, timeout=420):
    """Run zap-baseline.py in Docker against one URL and return finding dicts."""
    with tempfile.TemporaryDirectory() as tmp:
        cmd = ["docker", "run", "--rm", "-v", f"{tmp}:/zap/wrk:rw", IMAGE, "zap-baseline.py",
               "-t", url, "-J", "zap-report.json", "-m", "1", "-I"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ZapError("ZAP did not finish in time.")
        except OSError as exc:
            raise ZapError(f"Docker could not be started: {exc}")
        report = Path(tmp) / "zap-report.json"
        if not report.exists():
            tail = (proc.stderr or proc.stdout or "")[-300:]
            raise ZapError(f"ZAP did not produce a report. {tail}")
        data = json.loads(report.read_text(encoding="utf-8"))
    return parse_zap_report(data)