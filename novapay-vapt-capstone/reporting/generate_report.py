"""
generate_report.py — turns findings.json into a polished, client-ready
PDF penetration test report: cover page, executive summary with a severity
breakdown, scope, methodology, a findings summary table, one detailed
write-up per finding, and a remediation roadmap.

Usage:
    python3 generate_report.py --findings findings.json --out output/NovaPay_Pentest_Report.pdf
"""

import argparse
import json
import os
from collections import Counter

from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle, HRFlowable
)

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#B3272D"),
    "High": colors.HexColor("#D9700C"),
    "Medium": colors.HexColor("#C9A227"),
    "Low": colors.HexColor("#3B7A57"),
}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]

BRAND_DARK = colors.HexColor("#0E3B35")
BRAND_LIGHT_BG = colors.HexColor("#F7F5F0")


def build_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverTitle", fontSize=28, leading=34, textColor=BRAND_DARK, spaceAfter=10, fontName="Helvetica-Bold"))
    styles.add(ParagraphStyle(name="CoverSub", fontSize=13, leading=18, textColor=colors.HexColor("#5C6A65")))
    styles.add(ParagraphStyle(name="SectionHeading", fontSize=16, leading=20, textColor=BRAND_DARK, spaceBefore=18, spaceAfter=8, fontName="Helvetica-Bold"))
    styles.add(ParagraphStyle(name="FindingTitle", fontSize=13, leading=16, textColor=colors.black, spaceBefore=4, fontName="Helvetica-Bold"))
    styles.add(ParagraphStyle(name="FindingLabel", fontSize=9, leading=12, textColor=colors.HexColor("#5C6A65"), fontName="Helvetica-Bold"))
    styles.add(ParagraphStyle(name="Body", fontSize=10, leading=14.5, spaceAfter=6))
    styles.add(ParagraphStyle(name="PoC", fontSize=9.5, leading=13, fontName="Courier", backColor=colors.HexColor("#F2F0EA"), borderPadding=6, spaceBefore=6))
    return styles


def severity_badge_table(severity: str):
    color = SEVERITY_COLORS.get(severity, colors.grey)
    t = Table([[severity.upper()]], colWidths=[1.1 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), color),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def build_cover(story, styles, engagement, severity_counts):
    story.append(Spacer(1, 1.6 * inch))
    story.append(Paragraph(engagement["title"], styles["CoverTitle"]))
    story.append(Paragraph(f"Prepared for {engagement['client']}", styles["CoverSub"]))
    story.append(Spacer(1, 0.3 * inch))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#DAD5C8")))
    story.append(Spacer(1, 0.3 * inch))
    story.append(Paragraph(f"<b>Prepared by:</b> {engagement['tester']}", styles["Body"]))
    story.append(Paragraph(f"<b>Date:</b> {engagement['date']}", styles["Body"]))
    total = sum(severity_counts.values())
    story.append(Paragraph(f"<b>Total findings:</b> {total}", styles["Body"]))
    story.append(Spacer(1, 0.4 * inch))
    story.append(Paragraph(
        "<i>Confidential — for intended recipient only. This report documents a security "
        "assessment performed against an intentionally vulnerable practice environment "
        "built for training purposes.</i>", styles["Body"]))
    story.append(PageBreak())


def build_executive_summary(story, styles, engagement, severity_counts, findings):
    story.append(Paragraph("Executive Summary", styles["SectionHeading"]))
    total = sum(severity_counts.values())
    story.append(Paragraph(
        f"This engagement performed a full-scope assessment of {engagement['client']}, "
        f"covering reconnaissance, web application testing, API security testing, "
        f"network and infrastructure testing, and mobile application security testing. "
        f"In total, <b>{total} findings</b> were identified, including "
        f"<b>{severity_counts.get('Critical', 0)} Critical</b> and "
        f"<b>{severity_counts.get('High', 0)} High</b> severity issues requiring prompt remediation.",
        styles["Body"]))

    chained = [f for f in findings if f["id"] == "VULN-15"]
    if chained:
        story.append(Paragraph(
            "<b>Notably, one finding (VULN-15) chains a network-layer misconfiguration "
            "into a full authentication bypass of the API</b> — an anonymous FTP share "
            "exposed a leaked configuration file containing the API's JWT signing secret, "
            "which was then used to forge a valid administrator token with no valid "
            "credentials at all. This kind of cross-component chain typically represents "
            "materially higher real-world risk than any single finding considered in "
            "isolation.", styles["Body"]))

    story.append(Spacer(1, 0.15 * inch))
    story.append(Paragraph("Findings by severity", styles["FindingTitle"]))
    data = [["Severity", "Count"]]
    for sev in SEVERITY_ORDER:
        data.append([sev, str(severity_counts.get(sev, 0))])
    t = Table(data, colWidths=[2.5 * inch, 1 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DAD5C8")),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(PageBreak())


def build_scope_and_methodology(story, styles, engagement):
    story.append(Paragraph("Scope", styles["SectionHeading"]))
    for item in engagement["scope"]:
        story.append(Paragraph(f"&bull; {item}", styles["Body"]))

    story.append(Paragraph("Methodology", styles["SectionHeading"]))
    story.append(Paragraph(
        "This engagement followed a standard phased methodology: reconnaissance and "
        "service enumeration, followed by targeted testing of each discovered service "
        "against its relevant category (web application, API, network/infrastructure, "
        "or mobile), with manual verification of every automated finding before it was "
        "included in this report. Every finding below, with the exception of the mobile "
        "application findings (which require Android build tooling not available in the "
        "testing environment used — see the Mobile Application Security section), was "
        "independently reproduced and confirmed exploitable against a live instance of "
        "the target.", styles["Body"]))
    story.append(PageBreak())


def build_findings_summary_table(story, styles, findings):
    story.append(Paragraph("Findings Summary", styles["SectionHeading"]))

    cell_style = ParagraphStyle(name="TableCell", fontSize=8.5, leading=11, fontName="Helvetica")
    id_style = ParagraphStyle(name="IdCell", parent=cell_style, fontSize=7.3)
    header_style = ParagraphStyle(name="TableHeader", fontSize=8.5, leading=11, fontName="Helvetica-Bold", textColor=colors.white)

    def cell(text, sev_color=None, style=cell_style):
        s = style if sev_color is None else ParagraphStyle(
            name="SevCell", parent=style, textColor=sev_color, fontName="Helvetica-Bold")
        return Paragraph(text, s)

    # Plain strings here would silently refuse to wrap and overlap the row
    # below them — every cell must be a Paragraph so reportlab can compute
    # each row's real height from its wrapped content.
    data = [[Paragraph("ID", header_style), Paragraph("Title", header_style),
             Paragraph("Severity", header_style), Paragraph("Category", header_style)]]
    for f in findings:
        sev_color = SEVERITY_COLORS.get(f["severity"], colors.black)
        data.append([cell(f["id"], style=id_style), cell(f["title"]),
                     cell(f["severity"], sev_color), cell(f["category"])])

    t = Table(data, colWidths=[0.62 * inch, 2.78 * inch, 0.7 * inch, 1.85 * inch], repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_DARK),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DAD5C8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(t)
    story.append(PageBreak())


def build_detailed_findings(story, styles, findings):
    story.append(Paragraph("Detailed Findings", styles["SectionHeading"]))
    for f in findings:
        story.append(Paragraph(f"{f['id']}: {f['title']}", styles["FindingTitle"]))
        story.append(Spacer(1, 4))
        story.append(severity_badge_table(f["severity"]))
        story.append(Spacer(1, 8))

        meta = (f"<b>Component:</b> {f['component']} &nbsp;&nbsp;|&nbsp;&nbsp; "
                f"<b>CWE:</b> {f['cwe']} &nbsp;&nbsp;|&nbsp;&nbsp; <b>Mapping:</b> {f['owasp']}")
        story.append(Paragraph(meta, styles["Body"]))

        story.append(Paragraph("Description", styles["FindingLabel"]))
        story.append(Paragraph(f["description"], styles["Body"]))

        story.append(Paragraph("Proof of Concept", styles["FindingLabel"]))
        story.append(Paragraph(f["poc"], styles["PoC"]))
        story.append(Spacer(1, 6))

        story.append(Paragraph("Impact", styles["FindingLabel"]))
        story.append(Paragraph(f["impact"], styles["Body"]))

        story.append(Paragraph("Remediation", styles["FindingLabel"]))
        story.append(Paragraph(f["remediation"], styles["Body"]))

        story.append(Spacer(1, 10))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#DAD5C8")))
        story.append(Spacer(1, 10))


def build_roadmap(story, styles, findings):
    story.append(PageBreak())
    story.append(Paragraph("Remediation Roadmap", styles["SectionHeading"]))
    story.append(Paragraph(
        "Recommended remediation order, prioritizing by severity and by findings that "
        "enable further compromise if left unaddressed:", styles["Body"]))

    for sev in SEVERITY_ORDER:
        items = [f for f in findings if f["severity"] == sev]
        if not items:
            continue
        story.append(Paragraph(sev, styles["FindingTitle"]))
        for f in items:
            story.append(Paragraph(f"&bull; <b>{f['id']}</b> — {f['title']}", styles["Body"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default="findings.json")
    ap.add_argument("--out", default="output/NovaPay_Pentest_Report.pdf")
    args = ap.parse_args()

    with open(args.findings) as f:
        data = json.load(f)

    engagement = data["engagement"]
    findings = data["findings"]
    severity_counts = Counter(f["severity"] for f in findings)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    styles = build_styles()
    doc = SimpleDocTemplate(args.out, pagesize=letter,
                             leftMargin=0.85 * inch, rightMargin=0.85 * inch,
                             topMargin=0.9 * inch, bottomMargin=0.9 * inch)
    story = []

    build_cover(story, styles, engagement, severity_counts)
    build_executive_summary(story, styles, engagement, severity_counts, findings)
    build_scope_and_methodology(story, styles, engagement)
    build_findings_summary_table(story, styles, findings)
    build_detailed_findings(story, styles, findings)
    build_roadmap(story, styles, findings)

    doc.build(story)
    print(f"[+] Wrote {args.out}  ({sum(severity_counts.values())} findings)")


if __name__ == "__main__":
    main()
