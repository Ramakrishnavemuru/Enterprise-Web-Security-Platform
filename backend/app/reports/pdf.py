"""ReportLab rendering of stored, authorized scan data."""

import json
from html import escape
from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    PageBreak,
    LongTable,
    TableStyle,
    HRFlowable,
)

NAVY = colors.HexColor("#10243B")
INK = colors.HexColor("#1C2D3E")
SLATE = colors.HexColor("#587086")
TEAL = colors.HexColor("#087E8B")
LINE = colors.HexColor("#DCE5EC")
PALE = colors.HexColor("#F3F7FA")
SEVERITY_COLORS = {
    "critical": "#A3293D",
    "high": "#C54D2B",
    "medium": "#B97718",
    "low": "#2E7690",
    "info": "#597083",
}
PAGE_WIDTH = A4[0] - 36 * mm

styles = getSampleStyleSheet()
styles.add(
    ParagraphStyle(
        name="CoverEyebrowCustom",
        fontName="Helvetica-Bold",
        fontSize=10,
        leading=14,
        textColor=TEAL,
        spaceAfter=12,
    )
)
styles.add(
    ParagraphStyle(
        name="CoverTitleCustom",
        fontName="Helvetica-Bold",
        fontSize=30,
        leading=35,
        textColor=NAVY,
        spaceAfter=16,
    )
)
styles.add(
    ParagraphStyle(
        name="CoverSubtitleCustom",
        fontName="Helvetica",
        fontSize=15,
        leading=21,
        textColor=SLATE,
        spaceAfter=20,
    )
)
styles.add(
    ParagraphStyle(
        name="SectionCustom",
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=19,
        textColor=NAVY,
        spaceBefore=18,
        spaceAfter=9,
        keepWithNext=True,
    )
)
styles.add(
    ParagraphStyle(
        name="SubsectionCustom",
        fontName="Helvetica-Bold",
        fontSize=10.5,
        leading=14,
        textColor=INK,
        spaceBefore=12,
        spaceAfter=5,
        keepWithNext=True,
    )
)
styles.add(
    ParagraphStyle(
        name="BodyCustom",
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=INK,
        spaceAfter=6,
    )
)
styles.add(
    ParagraphStyle(
        name="SmallCustom",
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=SLATE,
        spaceAfter=4,
    )
)
styles.add(
    ParagraphStyle(
        name="TableHeadCustom",
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=11,
        textColor=colors.white,
    )
)
styles.add(
    ParagraphStyle(
        name="TableBodyCustom",
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=INK,
    )
)


def txt(value, limit=4000):
    if value is None:
        return "-"
    value = str(value).replace("\x00", "")[:limit]
    return escape(value).replace("\n", "<br/>")


def date(value):
    return value.strftime("%d %b %Y, %H:%M UTC") if value else "-"


def p(value, style="BodyCustom", limit=4000):
    return Paragraph(txt(value, limit), styles[style])


def section(title):
    return Paragraph(txt(title), styles["SectionCustom"])


def table(headers, rows, widths):
    data = [[Paragraph(txt(h), styles["TableHeadCustom"]) for h in headers]]
    data.extend(
        [
            [Paragraph(txt(cell, 1000), styles["TableBodyCustom"]) for cell in row]
            for row in rows
        ]
    )
    if len(data) == 1:
        data.append(
            [Paragraph("No records", styles["TableBodyCustom"])]
            + [""] * (len(headers) - 1)
        )
    result = LongTable(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    result.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE]),
                ("LINEBELOW", (0, -1), (-1, -1), 0.4, LINE),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    return result


def footer(canvas, doc):
    canvas.saveState()
    width, height = A4
    if doc.page == 1:
        canvas.setFillColor(NAVY)
        canvas.rect(0, height - 15 * mm, width, 15 * mm, fill=1, stroke=0)
        canvas.setFillColor(TEAL)
        canvas.rect(0, height - 17 * mm, width, 2 * mm, fill=1, stroke=0)
    else:
        canvas.setStrokeColor(LINE)
        canvas.line(18 * mm, height - 18 * mm, width - 18 * mm, height - 18 * mm)
        canvas.setFillColor(SLATE)
        canvas.setFont("Helvetica", 8)
        canvas.drawString(
            18 * mm, height - 15 * mm, "SECURITY ASSESSMENT  /  AUTHORIZED LOCAL SCOPE"
        )
    canvas.setStrokeColor(LINE)
    canvas.line(18 * mm, 16 * mm, width - 18 * mm, 16 * mm)
    canvas.setFillColor(SLATE)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(
        18 * mm, 11 * mm, "Enterprise Web Application Security Testing Platform"
    )
    canvas.drawRightString(width - 18 * mm, 11 * mm, f"Page {doc.page}")
    canvas.restoreState()


def generate_pdf(data):
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=24 * mm,
        bottomMargin=23 * mm,
        title=data["title"],
        author="Enterprise Web Application Security Testing Platform",
    )
    story = [
        Spacer(1, 56 * mm),
        Paragraph("AUTHORIZED SECURITY ASSESSMENT", styles["CoverEyebrowCustom"]),
        Paragraph(txt(data["title"], 180), styles["CoverTitleCustom"]),
        Paragraph(txt(data["project"].name, 180), styles["CoverSubtitleCustom"]),
        HRFlowable(width="100%", thickness=2, color=TEAL),
        Spacer(1, 12 * mm),
        p(f"Generated {date(data['generated_at'])}", "BodyCustom"),
        p(
            f"Scope: {len(data['targets'])} registered target(s) | {len(data['scans'])} scan(s)",
            "BodyCustom",
        ),
        p(
            "Classification: Analyst review required for potential findings.",
            "SmallCustom",
        ),
        PageBreak(),
    ]
    story += [
        section("01  Report metadata"),
        table(
            ["Field", "Value"],
            [
                ("Project", data["project"].name),
                ("Project ID", data["project"].id),
                ("Report generated", date(data["generated_at"])),
                ("Scan selection", data["scan_id"] or "All project scans"),
                ("Included finding statuses", ", ".join(data["statuses"])),
            ],
            [45 * mm, PAGE_WIDTH - 45 * mm],
        ),
    ]
    count = len(data["findings"])
    confirmed = data["verification"].get("confirmed", 0)
    potential = data["verification"].get("potential", 0)
    story += [
        section("02  Executive summary"),
        p(
            f"This assessment records {len(data['scans'])} scan(s), {len(data['services'])} discovered service record(s), "
            f"{len(data['endpoints'])} endpoint record(s), and {count} included finding(s). "
            f"{confirmed} finding(s) are analyst-confirmed and {potential} remain potential. "
            "The report reflects stored observations and analyst decisions at generation time."
        ),
        section("03  Authorized target and scope"),
    ]
    scope_rows = [
        (
            t.url,
            ", ".join(t.permitted_hosts),
            ", ".join(map(str, t.permitted_ports)),
            ", ".join(t.permitted_paths),
        )
        for t in data["targets"]
    ]
    story.append(
        table(
            ["Target URL", "Hosts", "Ports", "Paths"],
            scope_rows,
            [63 * mm, 40 * mm, 22 * mm, PAGE_WIDTH - 125 * mm],
        )
    )
    story += [
        section("04  Testing methodology"),
        p(
            "The platform validates target scope before each request. Enabled modules may perform bounded Nmap TCP service detection, HTTP response configuration checks, OpenAPI route inventory, explicitly configured two-account access checks, and controlled local SQL-error or HTML-reflection probes. Redirects are observed but not followed."
        ),
        p(
            "A missing header, SQL error, reflected marker, or successful cross-account response is not sufficient to confirm exploitability. Imported tool alerts and potential findings require manual validation."
        ),
        section("05  Scan execution summary"),
    ]
    scan_rows = [
        (
            s.id[:8],
            date(s.created_at),
            s.status,
            str(s.progress) + "%",
            str((s.result or {}).get("request_count", "-")),
        )
        for s in data["scans"]
    ]
    story.append(
        table(
            ["Scan", "Created", "Status", "Progress", "HTTP requests"],
            scan_rows,
            [25 * mm, 52 * mm, 28 * mm, 24 * mm, PAGE_WIDTH - 129 * mm],
        )
    )
    story += [section("06  Discovered ports and services")]
    service_rows = [
        (
            s.host,
            str(s.port),
            s.protocol,
            s.service_name or "Unknown",
            (" ".join(filter(None, [s.product, s.version])) or "-"),
        )
        for s in data["services"]
    ]
    story.append(
        table(
            ["Host", "Port", "Protocol", "Service", "Product / version"],
            service_rows,
            [44 * mm, 18 * mm, 24 * mm, 31 * mm, PAGE_WIDTH - 117 * mm],
        )
    )
    story += [section("07  Endpoint inventory")]
    endpoint_rows = [
        (
            e.method,
            e.url,
            ", ".join(e.query_parameters or []),
            str(e.status_code) if e.status_code else "-",
        )
        for e in data["endpoints"]
    ]
    story.append(
        table(
            ["Method", "URL", "Query parameters", "Status"],
            endpoint_rows,
            [20 * mm, 94 * mm, 43 * mm, PAGE_WIDTH - 157 * mm],
        )
    )
    story += [section("08  Vulnerability severity overview")]
    overview_rows = [
        (label.title(), str(data["severity"].get(label, 0)))
        for label in ("critical", "high", "medium", "low", "info")
    ]
    story.append(
        table(
            ["Severity", "Finding records"],
            overview_rows,
            [45 * mm, PAGE_WIDTH - 45 * mm],
        )
    )
    story.append(
        p(
            f"Confirmed: {confirmed}   |   Potential: {potential}   |   Other reviewed statuses: {count - confirmed - potential}",
            "SmallCustom",
        )
    )
    story += [section("09  Detailed findings")]
    if not data["findings"]:
        story.append(
            p(
                "No findings match the selected status filter. This does not establish that the target is free of vulnerabilities."
            )
        )
    groups = [
        (
            "Confirmed findings",
            [f for f in data["findings"] if f.finding_status == "confirmed"],
        ),
        (
            "Potential findings",
            [f for f in data["findings"] if f.finding_status == "potential"],
        ),
        (
            "Other reviewed findings",
            [
                f
                for f in data["findings"]
                if f.finding_status not in {"confirmed", "potential"}
            ],
        ),
    ]
    index = 0
    for group_title, group_findings in groups:
        if not group_findings:
            continue
        story.append(Paragraph(group_title, styles["SubsectionCustom"]))
        for finding in group_findings:
            index += 1
            story.append(
                Paragraph(
                    txt(f"{index:02d}  {finding.title}", 255),
                    styles["SubsectionCustom"],
                )
            )
            story.append(
                table(
                    ["Severity", "Finding status", "Confidence", "Source"],
                    [
                        (
                            finding.severity.title(),
                            (finding.finding_status or "Potential")
                            .replace("_", " ")
                            .title(),
                            finding.confidence or "Unspecified",
                            ", ".join(
                                finding.sources
                                or [finding.detection_source or "Unknown"]
                            ),
                        )
                    ],
                    [31 * mm, 44 * mm, 30 * mm, PAGE_WIDTH - 105 * mm],
                )
            )
            story += [
                Spacer(1, 3 * mm),
                p(f"Finding ID: {finding.id}", "SmallCustom"),
                p(f"Affected endpoint: {finding.endpoint_url or 'Not recorded'}"),
                p(f"Description: {finding.description}"),
                p(
                    f"Classification: {finding.owasp or 'Not mapped'} | {finding.cwe or 'CWE not assigned'}",
                    "SmallCustom",
                ),
                p(
                    f"Potential impact: {finding.impact or 'Impact requires analyst assessment.'}"
                ),
                p(
                    f"Recommended remediation: {finding.remediation or 'Review and validate the finding before planning remediation.'}"
                ),
                p(
                    f"First discovered: {date(finding.first_discovered)} | Last observed: {date(finding.last_observed)}",
                    "SmallCustom",
                ),
            ]
            items = data["evidence"].get(finding.id, [])[:3]
            if items:
                story.append(
                    Paragraph(
                        "Evidence and reproduction context", styles["SubsectionCustom"]
                    )
                )
                for item in items:
                    context = json.dumps(item.data, ensure_ascii=True, sort_keys=True)
                    story.append(p(f"{item.kind}: {context}", "SmallCustom", limit=750))
            else:
                story.append(
                    p("No evidence record is attached to this finding.", "SmallCustom")
                )
            story.append(
                HRFlowable(
                    width="100%", thickness=0.5, color=LINE, spaceBefore=6, spaceAfter=7
                )
            )
    story += [
        section("10  Limitations and exclusions"),
        p(
            "This platform currently scans only explicitly allowlisted loopback HTTP targets. HTTPS and active HSTS verification are excluded. OpenAPI endpoints are inventoried, not crawled. Probe signals are intentionally non-destructive and do not prove SQL injection or cross-site scripting. The report includes at most three bounded evidence excerpts per finding; full stored evidence remains available through the authenticated application."
        ),
        section("11  Final security assessment"),
        p(
            f'{confirmed} included finding(s) have an analyst-confirmed status; {potential} remain potential and require validation. Severity and priority reflect stored classifications, not a calculated CVSS score. Re-scan after remediation and compare findings, while treating absence in a later scan as "not observed" until independently verified.'
        ),
    ]
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
