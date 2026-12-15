"""Professional PDF audit report built with ReportLab."""
import json
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

from ..risk import SEVERITIES

NAVY = colors.HexColor("#0a1020")
BLUE = colors.HexColor("#3b82f6")
VIOLET = colors.HexColor("#8b5cf6")
INK = colors.HexColor("#1f2937")
GREY = colors.HexColor("#64748b")
LIGHT = colors.HexColor("#f1f5f9")
LINE = colors.HexColor("#cbd5e1")
SEV_COLOUR = {"CRITICAL": colors.HexColor("#dc2626"), "HIGH": colors.HexColor("#ea580c"),
              "MEDIUM": colors.HexColor("#ca8a04"), "LOW": colors.HexColor("#2563eb"),
              "INFORMATIONAL": colors.HexColor("#64748b")}

_base = getSampleStyleSheet()


def _style(name, **kw):
    parent = kw.pop("parent", _base["Normal"])
    return ParagraphStyle(name, parent=parent, **kw)


BODY = _style("body", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK)
SMALL = _style("small", fontName="Helvetica", fontSize=8, leading=11, textColor=GREY)
CELL = _style("cell", fontName="Helvetica", fontSize=8.5, leading=11, textColor=INK)
CELLB = _style("cellb", parent=CELL, fontName="Helvetica-Bold")
CELLW = _style("cellw", parent=CELL, fontName="Helvetica-Bold", textColor=colors.white)
H1 = _style("h1", fontName="Helvetica-Bold", fontSize=16, leading=20, textColor=NAVY, spaceBefore=6, spaceAfter=8)
H2 = _style("h2", fontName="Helvetica-Bold", fontSize=11.5, leading=15, textColor=VIOLET, spaceBefore=10, spaceAfter=4)
C_BRAND = _style("cbrand", fontName="Helvetica-Bold", fontSize=15, textColor=colors.white, leading=20)
C_TITLE = _style("ctitle", fontName="Helvetica-Bold", fontSize=28, textColor=colors.white, leading=34)
C_SUB = _style("csub", fontName="Helvetica", fontSize=11, textColor=colors.HexColor("#c7d2fe"), leading=15)
C_LABEL = _style("clabel", fontName="Helvetica", fontSize=9, textColor=colors.HexColor("#94a3b8"), leading=12)
C_VALUE = _style("cvalue", fontName="Helvetica-Bold", fontSize=12, textColor=colors.white, leading=16)
C_DEMO = _style("cdemo", fontName="Helvetica-Bold", fontSize=11, textColor=colors.HexColor("#fbbf24"), leading=15)


def esc(value):
    return escape(str(value if value is not None else "-"))


def P(text, style=CELL):
    return Paragraph(text, style)


def _grid(extra=None):
    cmds = [("GRID", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    return TableStyle(cmds + (extra or []))


def _chart(counts):
    values = [counts[s] for s in SEVERITIES]
    top = max(values) or 1
    step = max(1, -(-top // 5))
    drawing = Drawing(420, 190)
    bc = VerticalBarChart()
    bc.x, bc.y, bc.width, bc.height = 45, 30, 340, 130
    bc.data = [values]
    bc.categoryAxis.categoryNames = [s.title() for s in SEVERITIES]
    bc.categoryAxis.labels.fontSize = 8
    bc.valueAxis.valueMin, bc.valueAxis.valueMax, bc.valueAxis.valueStep = 0, step * 5, step
    bc.valueAxis.labels.fontSize = 8
    bc.barWidth = 28
    for i, name in enumerate(SEVERITIES):
        bc.bars[(0, i)].fillColor = SEV_COLOUR[name]
    drawing.add(bc)
    return drawing


def build_pdf(scan):
    """Return the PDF (bytes) for a completed scan."""
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=22 * mm, bottomMargin=18 * mm,
                            title=f"SECURESCAN AI report - {scan.domain}", author="SECURESCAN AI")
    findings = list(scan.findings)
    scored = [f for f in findings if f.observation != "not_completed"]
    skipped = [f for f in findings if f.observation == "not_completed"]
    counts = {s: sum(1 for f in scored if f.severity == s) for s in SEVERITIES}
    confirmed = sum(1 for f in scored if f.observation == "confirmed")
    potential = len(scored) - confirmed
    has_zap = any(f.source == "OWASP ZAP" for f in scored)
    chain = json.loads(scan.redirect_chain or "[]")
    generated = datetime.utcnow().strftime("%d %b %Y, %H:%M UTC")
    when = scan.started_at.strftime("%d %B %Y, %H:%M UTC")
    W = A4[0] - 36 * mm

    def cover_page(canvas, d):
        w, h = A4
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, w, h, stroke=0, fill=1)
        canvas.setFillColor(VIOLET)
        canvas.rect(0, h - 8 * mm, w, 8 * mm, stroke=0, fill=1)
        canvas.setFillColor(BLUE)
        canvas.rect(0, h - 8 * mm, w * 0.55, 8 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor("#94a3b8"))
        canvas.setFont("Helvetica", 8)
        canvas.drawString(18 * mm, 12 * mm, "CONFIDENTIAL - for the authorised owner of the assessed website only.")
        canvas.restoreState()

    def later_pages(canvas, d):
        w, h = A4
        canvas.saveState()
        canvas.setStrokeColor(LINE)
        canvas.line(18 * mm, h - 16 * mm, w - 18 * mm, h - 16 * mm)
        canvas.line(18 * mm, 14 * mm, w - 18 * mm, 14 * mm)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(NAVY)
        canvas.drawString(18 * mm, h - 13 * mm, "SECURESCAN AI")
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(GREY)
        canvas.drawString(46 * mm, h - 13 * mm, f"Security Assessment Report  |  {scan.domain}"
                          + ("  |  DEMO DATA" if scan.is_demo else ""))
        canvas.drawString(18 * mm, 9.5 * mm, "Confidential - authorised use only")
        canvas.drawRightString(w - 18 * mm, 9.5 * mm, f"Page {d.page}")
        canvas.restoreState()

    story = []
    # ---- Cover ----
    meta = [[P("Website", C_LABEL), P(esc(scan.domain), C_VALUE)],
            [P("URL assessed", C_LABEL), P(esc(scan.input_url), C_VALUE)],
            [P("Assessment date", C_LABEL), P(esc(when), C_VALUE)],
            [P("Overall risk score", C_LABEL), P(f"{scan.overall_risk} / 100", C_VALUE)],
            [P("Security grade", C_LABEL), P(esc(scan.grade), C_VALUE)],
            [P("Report generated", C_LABEL), P(esc(generated), C_VALUE)]]
    mt = Table(meta, colWidths=[40 * mm, W - 40 * mm])
    mt.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                            ("LINEBELOW", (0, 0), (-1, -2), 0.3, colors.HexColor("#233152"))]))
    story += [Spacer(1, 38 * mm), P("SECURESCAN AI", C_BRAND),
              P("Automated Web Application Vulnerability Assessment &amp; Risk Intelligence", C_SUB),
              Spacer(1, 22 * mm), P("Web Application Security<br/>Assessment Report", C_TITLE),
              Spacer(1, 14 * mm), mt]
    if scan.is_demo:
        story += [Spacer(1, 8 * mm), P("DEMO DATA - this report was generated from clearly labelled sample data, "
                                       "not from a real website.", C_DEMO)]
    story.append(PageBreak())

    # ---- Executive summary ----
    top = scored[0] if scored else None
    summary = (f"SECURESCAN AI performed a passive, non-destructive assessment of <b>{esc(scan.domain)}</b> on {esc(when)}. "
               f"The website received an overall risk score of <b>{scan.overall_risk}/100</b> "
               f"(security score {scan.security_score}/100, grade <b>{esc(scan.grade)}</b>). "
               f"{len(scored)} finding(s) were recorded: {counts['CRITICAL']} critical, {counts['HIGH']} high, "
               f"{counts['MEDIUM']} medium, {counts['LOW']} low and {counts['INFORMATIONAL']} informational. "
               f"{confirmed} are confirmed observations and {potential} are potential weaknesses whose exploitability "
               f"was not verified.")
    if top:
        summary += (f" The highest-priority item is <i>{esc(top.title)}</i> (risk score {top.risk_score}, {esc(top.severity)}); "
                    f"recommended urgency: {esc(top.urgency)}.")
    else:
        summary += " The checks that were run did not identify any weaknesses."
    if skipped:
        summary += f" {len(skipped)} check(s) could not be completed and are listed separately."
    story += [P("1. Executive summary", H1), P(summary, BODY)]

    # ---- Website information ----
    tls_text = "Not available"
    if scan.tls_expiry:
        tls_text = f"{scan.tls_expiry.strftime('%d %b %Y')} ({(scan.tls_expiry - datetime.utcnow()).days} days remaining at report time)"
    hops = " > ".join(f"{h['status']} {h['url']}" for h in chain) or "None"
    info = [("Website domain", scan.domain), ("Input URL", scan.input_url), ("Final URL", scan.final_url),
            ("Protocol", "HTTPS" if (scan.final_url or "").startswith("https") else "HTTP"),
            ("HTTP status code", scan.status_code), ("Response time", f"{scan.response_time_ms} ms"),
            ("Redirect chain", hops), ("Server header", scan.server_header or "Not disclosed"),
            ("TLS certificate expiry", tls_text), ("Scan profile", scan.profile)]
    story += [P("2. Website information", H1)]
    t = Table([[P(esc(k), CELLB), P(esc(v))] for k, v in info], colWidths=[45 * mm, W - 45 * mm])
    t.setStyle(_grid([("BACKGROUND", (0, 0), (0, -1), LIGHT)]))
    story.append(t)

    # ---- Security overview ----
    story += [P("3. Security overview and risk classification", H1)]
    head = [P("Overall risk", CELLW), P("Security score", CELLW), P("Grade", CELLW), P("Findings", CELLW)]
    row = [P(f"<b>{scan.overall_risk}</b> / 100"), P(f"<b>{scan.security_score}</b> / 100"),
           P(f"<b>{esc(scan.grade)}</b>"), P(f"<b>{len(scored)}</b>")]
    ov = Table([head, row], colWidths=[W / 4] * 4)
    ov.setStyle(_grid([("BACKGROUND", (0, 0), (-1, 0), NAVY)]))
    sev_head = [P(s.title(), CELLW) for s in SEVERITIES]
    sev_row = [P(f"<b>{counts[s]}</b>") for s in SEVERITIES]
    st = Table([sev_head, sev_row], colWidths=[W / 5] * 5)
    st.setStyle(_grid([("BACKGROUND", (i, 0), (i, 0), SEV_COLOUR[s]) for i, s in enumerate(SEVERITIES)]))
    story += [ov, Spacer(1, 5 * mm), st, Spacer(1, 4 * mm), P("Risk distribution", H2), _chart(counts),
              P("Scores come from a custom, documented model (impact x likelihood x 4 x exposure x confidence). "
                "They are not CVSS scores. See section 7.", SMALL)]

    # ---- Vulnerability summary ----
    story += [PageBreak(), P("4. Vulnerability summary and priority ranking", H1)]
    rows = [[P(h, CELLW) for h in ("Rank", "Finding ID", "Title", "Severity", "Score", "Type")]]
    styles = [("BACKGROUND", (0, 0), (-1, 0), NAVY)]
    for i, f in enumerate(scored, start=1):
        rows.append([P(str(f.priority)), P(esc(f.finding_code)), P(esc(f.title)),
                     P(esc(f.severity), CELLW), P(str(f.risk_score)), P(esc(f.observation))])
        styles.append(("BACKGROUND", (3, i), (3, i), SEV_COLOUR[f.severity]))
    if scored:
        vt = Table(rows, colWidths=[12 * mm, 28 * mm, W - 12 * mm - 28 * mm - 26 * mm - 14 * mm - 22 * mm,
                                    26 * mm, 14 * mm, 22 * mm], repeatRows=1)
        vt.setStyle(_grid(styles))
        story.append(vt)
    else:
        story.append(P("No findings were recorded for this assessment.", BODY))

    # ---- Detailed findings ----
    story += [PageBreak(), P("5. Detailed findings", H1)]
    for f in scored:
        header = Table([[P(f"#{f.priority}  {esc(f.title)}", CELLW), P(f"{esc(f.severity)}  ({f.risk_score})", CELLW)]],
                       colWidths=[W - 38 * mm, 38 * mm])
        header.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), NAVY), ("BACKGROUND", (1, 0), (1, 0), SEV_COLOUR[f.severity]),
                                    ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        fields = [("Finding ID", f.finding_code), ("Category", f.category), ("Affected website", scan.domain),
                  ("Observation type", f.observation), ("Source", f.source + (" (DEMO DATA)" if f.is_demo else "")),
                  ("Detected", f.detected_at.strftime("%d %b %Y, %H:%M UTC")), ("Status", f.status),
                  ("Description", f.description), ("Evidence", (f.evidence or "")[:1500]),
                  ("Potential impact", f.potential_impact), ("Recommended remediation", f.remediation),
                  ("Why this classification", f.risk_explanation), ("Remediation urgency", f.urgency)]
        body = Table([[P(esc(k), CELLB), P(esc(v))] for k, v in fields], colWidths=[40 * mm, W - 40 * mm])
        body.setStyle(_grid([("BACKGROUND", (0, 0), (0, -1), LIGHT)]))
        story += [KeepTogether([header, body]), Spacer(1, 5 * mm)]
    if not scored:
        story.append(P("No detailed findings to display.", BODY))
    if skipped:
        story.append(P("Checks that could not be completed", H2))
        for f in skipped:
            story.append(P(f"<b>{esc(f.title)}</b>: {esc(f.evidence)}", BODY))

    # ---- Methodology ----
    story += [PageBreak(), P("6. Assessment scope and checks performed", H1),
              P("Only passive, non-destructive checks were performed: URL and DNS validation, one or more HTTP GET "
                "requests (redirects re-validated), TLS certificate inspection, security header review, cookie attribute "
                "review, server information disclosure review and a request for /.well-known/security.txt. "
                "No exploitation, payload injection, credential testing or data extraction was attempted.", BODY)]
    if has_zap:
        story.append(P("Findings whose Source is <b>OWASP ZAP</b> come from the ZAP baseline (passive) scan; all other "
                       "findings come from the SECURESCAN AI Python engine.", BODY))
    story += [P("7. Risk scoring methodology", H1),
              P("risk score = Impact (1-5) x Likelihood (1-5) x 4 x Exposure x Confidence. Exposure is 1.0 for a public "
                "website. Confidence is 1.0 for a confirmed observation and 0.8 for a potential weakness. Bands: "
                "CRITICAL >= 75, HIGH >= 50, MEDIUM >= 25, LOW >= 10, otherwise INFORMATIONAL. Overall risk = "
                "min(100, 0.6 x highest score + 0.1 x sum of the other scores); security score = 100 - overall risk. "
                "Grades: A >= 90, B >= 80, C >= 70, D >= 60, otherwise F. This is a custom model and is not an official "
                "CVSS score.", BODY),
              P("8. Assessment limitations", H1)]
    for text in ("The assessment is a snapshot taken at one moment; results can change at any time.",
                 "Only the pages requested were examined, usually the landing page. Other pages may behave differently.",
                 "Missing security headers are reported as potential weaknesses; they are not proof of an exploitable vulnerability.",
                 "Cookie checks cover only cookies set in the observed responses.",
                 "No authenticated areas, application logic, injection flaws or server-side issues were tested.",
                 "TLS was checked from the network location of the machine running the scan.",
                 "A clean result does not mean the website is secure."):
        story.append(P("- " + esc(text), BODY))
    story += [P("9. Disclaimer", H1),
              P("This report was produced by an automated academic tool. It is provided for information only, without "
                "warranty. It must only be used for websites that the recipient owns or is explicitly authorised to "
                "assess. SECURESCAN AI and its authors accept no liability for decisions made on the basis of this report.", BODY)]
    doc.build(story, onFirstPage=cover_page, onLaterPages=later_pages)
    return buf.getvalue()
