"""Professional PDF investigation report generator using ReportLab."""

from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

# Navy-blue & slate executive color palette
NAVY_DARK = colors.HexColor("#0B1630")
NAVY_PRIMARY = colors.HexColor("#102042")
ACCENT_BLUE = colors.HexColor("#0284C7")
SLATE_BORDER = colors.HexColor("#CBD5E1")
SLATE_LIGHT = colors.HexColor("#F8FAFC")
TEXT_DARK = colors.HexColor("#0F172A")
TEXT_MUTED = colors.HexColor("#475569")

SEVERITY_COLORS = {
    "Critical": (colors.HexColor("#FEE2E2"), colors.HexColor("#B91C1C")),
    "High": (colors.HexColor("#FFEDD5"), colors.HexColor("#C2410C")),
    "Medium": (colors.HexColor("#FEF3C7"), colors.HexColor("#B45309")),
    "Low": (colors.HexColor("#E0F2FE"), colors.HexColor("#0369A1")),
    "Informational": (colors.HexColor("#F1F5F9"), colors.HexColor("#334155")),
    "Unknown": (colors.HexColor("#E2E8F0"), colors.HexColor("#475569")),
}

PROVIDER_SECTIONS = (
    ("virustotal", "VirusTotal"),
    ("abuseipdb", "AbuseIPDB"),
    ("otx", "AlienVault OTX"),
)

_SENSITIVE_KEY_TOKENS = ("api_key", "apikey", "secret", "token", "password", "authorization")


class _NumberedCanvas(canvas.Canvas):
    """Canvas subclass that renders accurate 'Page X of Y' footers on every page."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_page_footer(total_pages)
            super().showPage()
        super().save()

    def _draw_page_footer(self, total_pages):
        page_num = self._pageNumber
        width, _height = letter
        self.saveState()
        self.setStrokeColor(SLATE_BORDER)
        self.setLineWidth(0.6)
        self.line(0.65 * inch, 0.58 * inch, width - 0.65 * inch, 0.58 * inch)
        self.setFont("Helvetica", 8.5)
        self.setFillColor(TEXT_MUTED)
        self.drawString(
            0.65 * inch,
            0.40 * inch,
            "ThreatLens Investigation Report — Confidential SOC Documentation",
        )
        self.drawRightString(
            width - 0.65 * inch,
            0.40 * inch,
            f"Page {page_num} of {total_pages}",
        )
        self.restoreState()


def _safe_text(value, default="N/A"):
    """Convert any value to XML-escaped plain text safe for ReportLab Paragraphs."""
    if value is None:
        return escape(default)
    text = str(value).strip()
    if not text:
        return escape(default)
    return escape(text)


def _is_sensitive_key(key_name):
    """Identify field names that could correspond to credentials or secrets."""
    normalized = str(key_name or "").lower().replace(" ", "").replace("_", "").replace("-", "")
    return any(tok.replace("_", "") in normalized for tok in _SENSITIVE_KEY_TOKENS)


def _build_styles():
    """Create consistent typography styles for the PDF report."""
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "TLTitle",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=18,
            leading=22,
            textColor=colors.white,
            spaceAfter=2,
        ),
        "subtitle": ParagraphStyle(
            "TLSubtitle",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor("#BAE6FD"),
        ),
        "notice": ParagraphStyle(
            "TLNotice",
            parent=base["Normal"],
            fontName="Helvetica-Oblique",
            fontSize=8.5,
            leading=12,
            textColor=TEXT_MUTED,
            spaceBefore=4,
            spaceAfter=10,
        ),
        "section": ParagraphStyle(
            "TLSection",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=16,
            textColor=NAVY_DARK,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "subsection": ParagraphStyle(
            "TLSubsection",
            parent=base["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=10.5,
            leading=14,
            textColor=NAVY_PRIMARY,
            spaceBefore=8,
            spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "TLBody",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=13.5,
            textColor=TEXT_DARK,
            spaceAfter=4,
        ),
        "label": ParagraphStyle(
            "TLLabel",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=12.5,
            textColor=NAVY_PRIMARY,
        ),
        "bullet": ParagraphStyle(
            "TLBullet",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9.2,
            leading=13,
            leftIndent=12,
            textColor=TEXT_DARK,
            spaceAfter=3,
        ),
    }


def _styled_kv_table(rows, col_widths, styles):
    """Build a clean two-column key-value table with navy accents."""
    formatted_rows = [
        [
            Paragraph(_safe_text(k), styles["label"]),
            Paragraph(_safe_text(v), styles["body"]),
        ]
        for k, v in rows
    ]
    table = Table(formatted_rows, colWidths=col_widths)
    table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), SLATE_LIGHT),
            ("BACKGROUND", (1, 0), (1, -1), colors.white),
            ("BOX", (0, 0), (-1, -1), 0.75, SLATE_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, SLATE_BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ])
    )
    return table


def _index_providers(raw_providers):
    """Map stored provider results cleanly by provider_id without trusting raw shapes."""
    indexed = {}
    if not isinstance(raw_providers, list):
        return indexed

    for item in raw_providers:
        if not isinstance(item, dict):
            continue
        pid = str(item.get("provider_id", "")).strip().lower()
        if not pid:
            pname = str(item.get("provider", "")).strip().lower()
            if pname == "virustotal":
                pid = "virustotal"
            elif pname == "abuseipdb":
                pid = "abuseipdb"
            elif pname in ("alienvault otx", "otx"):
                pid = "otx"
        if pid:
            indexed[pid] = item
    return indexed


def _format_provider_metrics(provider_dict):
    """Extract clean, non-sensitive metric rows from a stored provider record."""
    rows = []
    details = provider_dict.get("details")
    if isinstance(details, list):
        for entry in details:
            if not isinstance(entry, dict):
                continue
            label = entry.get("label")
            if label and not _is_sensitive_key(label):
                rows.append((str(label), str(entry.get("value", "N/A"))))

    if not rows:
        metrics = provider_dict.get("metrics")
        if isinstance(metrics, dict):
            for key, val in metrics.items():
                if not _is_sensitive_key(key):
                    pretty_key = str(key).replace("_", " ").title()
                    rows.append((pretty_key, str(val)))

    return rows


def generate_investigation_report(investigation, generated_at=None):
    """
    Generate a PDF investigation report from a stored SQLite investigation record.

    Args:
        investigation: Dictionary returned by get_investigation_by_id().
        generated_at: Optional UTC timestamp string override (for deterministic tests).

    Returns:
        Raw PDF bytes starting with '%PDF-'.
    """
    if not isinstance(investigation, dict):
        raise ValueError("Investigation record must be a dictionary.")

    styles = _build_styles()
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.60 * inch,
        bottomMargin=0.72 * inch,
        title=f"ThreatLens Investigation Report #{investigation.get('id', 'N/A')}",
        author="ThreatLens SOC Platform",
    )

    page_width = letter[0] - 1.30 * inch
    col_widths = [1.85 * inch, page_width - 1.85 * inch]

    report_timestamp = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    inv_id = investigation.get("id", "N/A")
    indicator = investigation.get("indicator", "N/A")
    ioc_type = investigation.get("ioc_type", "Unknown")
    validation_status = investigation.get("validation_status", "Unknown")
    investigated_at = investigation.get("created_at", "Unknown")

    severity = str(investigation.get("severity") or "Unknown")
    if severity not in SEVERITY_COLORS:
        severity = "Unknown"
    risk_score = investigation.get("risk_score", 0)
    score_display = "-- / 100 (Insufficient Data)" if severity == "Unknown" else f"{risk_score} / 100"
    overall_verdict = str(investigation.get("overall_verdict") or "unknown").capitalize()
    confidence = str(investigation.get("confidence") or "None")
    agreement = str(investigation.get("provider_agreement") or "Insufficient Data")
    explanation = str(investigation.get("explanation") or "").strip()

    factors = investigation.get("contributing_factors")
    if not isinstance(factors, list):
        factors = []

    raw_providers = investigation.get("provider_results")
    indexed_providers = _index_providers(raw_providers)

    elements = []

    # --- A. Report Header ---
    header_banner = Table(
        [
            [Paragraph("ThreatLens — Threat Intelligence Investigation Report", styles["title"])],
            [
                Paragraph(
                    f"Investigation ID: #{_safe_text(inv_id)} &nbsp;&nbsp;|&nbsp;&nbsp; "
                    f"Report Generated: {_safe_text(report_timestamp)}",
                    styles["subtitle"],
                )
            ],
        ],
        colWidths=[page_width],
    )
    header_banner.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), NAVY_DARK),
            ("LINEBELOW", (0, -1), (-1, -1), 2.5, ACCENT_BLUE),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("RIGHTPADDING", (0, 0), (-1, -1), 12),
            ("TOPPADDING", (0, 0), (0, 0), 10),
            ("BOTTOMPADDING", (0, 0), (0, 0), 2),
            ("TOPPADDING", (0, 1), (0, 1), 0),
            ("BOTTOMPADDING", (0, 1), (0, 1), 10),
        ])
    )
    elements.append(header_banner)
    elements.append(
        Paragraph(
            "CONFIDENTIALITY NOTICE: This report contains internal Security Operations Center (SOC) "
            "triage findings generated strictly from stored investigation data. Do not distribute externally "
            "without authorization.",
            styles["notice"],
        )
    )

    # --- B. IOC Information ---
    elements.append(Paragraph("1. IOC Information", styles["section"]))
    ioc_rows = [
        ("Submitted Indicator", indicator),
        ("IOC Category", ioc_type),
        ("Validation Status", validation_status),
        ("Investigation Timestamp", investigated_at),
    ]
    elements.append(_styled_kv_table(ioc_rows, col_widths, styles))

    # --- C. Risk Assessment ---
    elements.append(Paragraph("2. Risk Assessment", styles["section"]))
    sev_bg, sev_fg = SEVERITY_COLORS[severity]
    sev_style = ParagraphStyle(
        "TLSeverityValue",
        parent=styles["body"],
        fontName="Helvetica-Bold",
        textColor=sev_fg,
    )
    risk_table_rows = [
        [Paragraph("Risk Score", styles["label"]), Paragraph(_safe_text(score_display), styles["body"])],
        [Paragraph("Severity Level", styles["label"]), Paragraph(_safe_text(severity.upper()), sev_style)],
        [Paragraph("Overall Verdict", styles["label"]), Paragraph(_safe_text(overall_verdict), styles["body"])],
        [Paragraph("Confidence Level", styles["label"]), Paragraph(_safe_text(confidence), styles["body"])],
        [Paragraph("Provider Agreement", styles["label"]), Paragraph(_safe_text(agreement), styles["body"])],
    ]
    risk_table = Table(risk_table_rows, colWidths=col_widths)
    risk_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), SLATE_LIGHT),
            ("BACKGROUND", (1, 0), (1, -1), colors.white),
            ("BACKGROUND", (1, 1), (1, 1), sev_bg),
            ("BOX", (0, 0), (-1, -1), 0.75, SLATE_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, SLATE_BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ])
    )
    elements.append(risk_table)

    # --- D. Threat Intelligence Findings ---
    elements.append(Paragraph("3. Threat Intelligence Findings", styles["section"]))
    unavailable_sources = []

    for pid, display_name in PROVIDER_SECTIONS:
        elements.append(Paragraph(display_name, styles["subsection"]))
        pdata = indexed_providers.get(pid)

        if not pdata:
            unavailable_sources.append(f"{display_name} (not recorded in stored snapshot)")
            elements.append(
                _styled_kv_table(
                    [
                        ("Lookup Status", "Not Recorded"),
                        ("Verdict", "Unknown"),
                        ("Findings", f"No stored findings were recorded for {display_name}."),
                    ],
                    col_widths,
                    styles,
                )
            )
            continue

        status_raw = str(pdata.get("status") or "unknown").lower()
        supported = pdata.get("supported", True)
        p_verdict = str(pdata.get("verdict") or "unknown").capitalize()
        summary = pdata.get("summary") or "No summary recorded."

        if not supported or status_raw == "unsupported":
            status_label = "Unsupported for IOC Category"
            unavailable_sources.append(f"{display_name} (unsupported for {ioc_type})")
        elif status_raw == "ok":
            status_label = "Success"
        elif status_raw == "rate_limited":
            status_label = "Rate Limited"
            unavailable_sources.append(f"{display_name} (rate limited)")
        elif status_raw == "not_found":
            status_label = "Not Found"
            unavailable_sources.append(f"{display_name} (indicator not found)")
        elif status_raw == "missing_key":
            status_label = "Missing Credentials"
            unavailable_sources.append(f"{display_name} (missing API credentials)")
        else:
            status_label = "Unavailable / Failed"
            unavailable_sources.append(f"{display_name} ({status_raw})")

        provider_rows = [
            ("Lookup Status", status_label),
            ("Provider Verdict", p_verdict),
            ("Summary", summary),
        ]
        provider_rows.extend(_format_provider_metrics(pdata))
        elements.append(_styled_kv_table(provider_rows, col_widths, styles))

    # --- E. Evidence Analysis ---
    elements.append(Paragraph("4. Evidence Analysis", styles["section"]))
    elements.append(
        Paragraph(
            f"<b>Score Explanation:</b> {_safe_text(explanation, 'No automated score explanation was recorded.')}",
            styles["body"],
        )
    )

    disagreement_factors = [
        str(f) for f in factors if "disagreement" in str(f).lower() or "conflicting" in str(f).lower()
    ]
    if disagreement_factors:
        elements.append(
            Paragraph(
                f"<b>Provider Disagreements:</b> {_safe_text('; '.join(disagreement_factors))}",
                styles["body"],
            )
        )
    else:
        elements.append(
            Paragraph(
                f"<b>Provider Disagreements:</b> None observed ({_safe_text(agreement)}).",
                styles["body"],
            )
        )

    if unavailable_sources:
        elements.append(
            Paragraph(
                f"<b>Unknown / Unavailable Sources:</b> {_safe_text(', '.join(unavailable_sources))}. "
                "Unavailable or unsupported providers are excluded from scoring and never treated as clean.",
                styles["body"],
            )
        )
    else:
        elements.append(
            Paragraph(
                "<b>Unknown / Unavailable Sources:</b> All integrated threat intelligence providers returned usable results.",
                styles["body"],
            )
        )

    elements.append(Paragraph("Contributing Risk Factors", styles["subsection"]))
    if factors:
        for factor in factors:
            elements.append(Paragraph(f"&bull; {_safe_text(factor)}", styles["bullet"]))
    else:
        elements.append(
            Paragraph("&bull; No contributing risk factors were recorded for this investigation.", styles["bullet"])
        )

    # --- F. Investigation Summary ---
    elements.append(Paragraph("5. Investigation Summary", styles["section"]))
    if severity == "Unknown":
        conclusion = (
            "Insufficient threat intelligence evidence was available at the time of investigation. "
            "Treat this indicator as unverified and review provider availability before closing triage."
        )
    elif overall_verdict.lower() == "malicious":
        conclusion = (
            f"Evidence supports a Malicious assessment ({severity} severity, {score_display}). "
            "Escalate according to SOC incident response playbooks and correlate with internal telemetry."
        )
    elif overall_verdict.lower() == "suspicious":
        conclusion = (
            f"Evidence indicates Suspicious activity ({severity} severity, {score_display}). "
            "Perform secondary analyst verification and inspect internal logs before taking blocking action."
        )
    else:
        conclusion = (
            f"Available intelligence providers reported Harmless ({severity} severity, {score_display}). "
            "Continue monitoring if local telemetry suggests anomalous behavior."
        )

    summary_rows = [
        (
            "Technical Summary",
            f"Indicator '{indicator}' ({ioc_type}) was validated as {validation_status} on {investigated_at}. "
            f"Risk scoring produced {score_display} ({severity} severity, {confidence} confidence).",
        ),
        (
            "Important Limitations",
            "This report reflects a point-in-time snapshot from stored database records. ThreatLens does not "
            "execute files, detonate payloads, or visit submitted URLs, and unavailable providers do not imply safety.",
        ),
        ("Evidence-Based Conclusion", conclusion),
    ]
    elements.append(_styled_kv_table(summary_rows, col_widths, styles))
    elements.append(Spacer(1, 0.1 * inch))

    doc.build(elements, canvasmaker=_NumberedCanvas)
    return buffer.getvalue()
