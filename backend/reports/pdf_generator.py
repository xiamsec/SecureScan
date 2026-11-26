# backend/reports/pdf_generator.py
from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer, Table, TableStyle,
    Image, PageBreak
)

# ---------- Paths ----------
BACKEND_DIR = Path(__file__).resolve().parents[1]     # .../backend
PROJECT_DIR = BACKEND_DIR.parent                      # project root
FRONTEND_PUBLIC = PROJECT_DIR / "frontend" / "public"
DEFAULT_LOGO = FRONTEND_PUBLIC / "logo.png"

# ---------- Styles ----------
styles = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=styles["Heading1"], fontName="Helvetica-Bold",
                    fontSize=20, textColor=colors.HexColor("#111827"), spaceAfter=6)
H2 = ParagraphStyle("H2", parent=styles["Heading2"], fontName="Helvetica-Bold",
                    fontSize=13, textColor=colors.HexColor("#111827"), spaceBefore=8, spaceAfter=6)
P  = ParagraphStyle("P",  parent=styles["BodyText"], fontName="Helvetica",
                    fontSize=10, leading=14, textColor=colors.HexColor("#111827"))
SM = ParagraphStyle("SM", parent=P, fontSize=9, textColor=colors.HexColor("#6B7280"))
BADGE = ParagraphStyle("BADGE", parent=P, fontName="Helvetica-Bold",
                       fontSize=10, textColor=colors.white, alignment=TA_CENTER)

SEV_COLORS = {
    "Critical": colors.HexColor("#DC2626"),
    "High":     colors.HexColor("#EA580C"),
    "Medium":   colors.HexColor("#D97706"),
    "Low":      colors.HexColor("#2563EB"),
    "Info":     colors.HexColor("#6B7280"),
}

def _esc(s: Optional[str]) -> str:
    return (s or "").replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

def _find_logo() -> Optional[str]:
    if DEFAULT_LOGO.exists(): return str(DEFAULT_LOGO)
    alt = PROJECT_DIR / "logo.png"
    return str(alt) if alt.exists() else None

def _badge(text: str, bg: colors.Color, w=36*mm, h=8*mm) -> Table:
    t = Table([[text]], colWidths=[w], rowHeights=[h], hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), bg),
        ("TEXTCOLOR", (0,0), (-1,-1), colors.white),
        ("ALIGN", (0,0), (-1,-1), "CENTER"),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("FONTNAME", (0,0), (-1,-1), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 9),
        ("BOX", (0,0), (-1,-1), 0, bg),
    ]))
    return t

def _rating_row(label: str, count: int, total: int, color: colors.Color):
    total = max(1, total)
    width_mm = 90
    pct = min(1.0, (count or 0) / total)
    bar_w = pct * width_mm
    empty_w = width_mm - bar_w

    bar = Table([["",""]], colWidths=[bar_w*mm, empty_w*mm], rowHeights=[5*mm])
    bar.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,0), color),
        ("BACKGROUND", (1,0), (1,0), colors.HexColor("#E5E7EB")),
        ("BOX", (0,0), (-1,-1), 0.25, colors.HexColor("#D1D5DB")),
    ]))
    row = Table([[label, bar, str(count or 0)]], colWidths=[20*mm, width_mm*mm, 10*mm])
    row.setStyle(TableStyle([
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("TEXTCOLOR", (0,0), (0,0), colors.HexColor("#1F2937")),
        ("TEXTCOLOR", (2,0), (2,0), colors.HexColor("#111827")),
        ("FONTSIZE", (0,0), (-1,-1), 9),
    ]))
    return row

def _p(s: str) -> Paragraph:
    return Paragraph(_esc(s), P)

def _sanitize_href(url: str) -> str:
    """
    href অ্যাট্রিবিউটে quote/space থাকলে ReportLab ভেঙে যায়।
    এগুলোকে percent-encode করে দেই এবং ডেঞ্জারাস স্কিম ব্লক করি।
    """
    if not url:
        return ""
    u = str(url)
    # dangerous schemes block
    if u.lower().startswith(("javascript:", "data:", "vbscript:")):
        return ""
    # encode quotes & spaces (minimum needed)
    u = u.replace('"', "%22").replace("'", "%27").replace(" ", "%20")
    return u

def _plink(url: Optional[str], maxlen=95) -> Paragraph:
    if not url:
        return Paragraph("—", P)
    disp = url if len(url) <= maxlen else (url[:maxlen-1] + "…")
    safe_href = _sanitize_href(url)
    if not safe_href:
        # unsafe/invalid href হলে প্লেইন টেক্সট দেখাই, যাতে ক্র্যাশ না হয়
        return Paragraph(_esc(disp), P)
    # href-এ ডাবল-কোট; ভেতরের কোট/স্পেস আমরা %xx করেছি
    return Paragraph(f'<link href="{_esc(safe_href)}" color="blue">{_esc(disp)}</link>', P)

def _section_title(text: str) -> Paragraph:
    return Paragraph(f"<b>{_esc(text)}</b>", H2)

CAT_ORDER = ["security", "infra", "performance", "load"]
CAT_TITLES = {"security": "Security & Vulnerability Testing", "infra": "Infrastructure, SSL & Configuration Auditing",
              "performance": "Performance & Optimization Testing", "load": "Load & Stress Testing"}


def _load_section(items: List[Dict[str, Any]]) -> List:
    """Load-test step table (the step JSON is stored in the finding's payload)."""
    import json as _json
    steps = []
    for f in items:
        if (f.get("vuln_type") or "").startswith("Load step"):
            try:
                steps.append(_json.loads(f.get("payload") or "{}"))
            except ValueError:
                pass
    if not steps:
        return []
    steps.reverse()  # findings come newest first
    rows = [["Phase", "Visitors", "Req/s", "p50 ms", "p95 ms", "p99 ms", "Errors", "Result"]]
    for s in steps:
        ms = lambda v: "—" if v is None else f"{v:.0f}"
        rows.append([_p(str(s.get("phase", ""))), str(s.get("users", "")), str(s.get("rps", "")), ms(s.get("p50")),
                     ms(s.get("p95")), ms(s.get("p99")), f"{s.get('err_pct', 0)}%", str(s.get("verdict", ""))])
    t = Table(rows, colWidths=[46*mm, 18*mm, 16*mm, 16*mm, 16*mm, 16*mm, 18*mm, 20*mm], repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#EDE9FE")),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"), ("FONTSIZE", (0,0), (-1,-1), 8.5),
        ("GRID", (0,0), (-1,-1), 0.25, colors.HexColor("#E5E7EB")), ("VALIGN", (0,0), (-1,-1), "TOP"),
    ]))
    for r, s in enumerate(steps, 1):
        col = {"PASS": "#047857", "WARN": "#B45309", "FAIL": "#B91C1C"}.get(s.get("verdict"), "#111827")
        t.setStyle(TableStyle([("TEXTCOLOR", (7,r), (7,r), colors.HexColor(col)), ("FONTNAME", (7,r), (7,r), "Helvetica-Bold")]))
    return [t, Spacer(1, 3*mm)]


def generate_pdf_report(scan_results: Dict[str, Any], filename: str = "scan_report.pdf") -> bytes:
    """
    Inputs (keys):
      meta: { target_url, started_at, finished_at, duration, tests_performed, status }
      summary: { overall_risk, counts: {Critical, High, Medium, Low, Info} }
      findings: [ {vuln_type, severity, proof_url, payload, evidence, ...}, ... ]  # 'url' also supported for backward-compat
      payloads_used: { family: [payload, ...] }  (optional)
      scanner: { name, version }                  (optional)
      scan_id: int                                (optional)
    """
    doc = BaseDocTemplate(
        filename, pagesize=A4,
        leftMargin=16*mm, rightMargin=16*mm, topMargin=16*mm, bottomMargin=16*mm,
        title="SecureScan – Website Vulnerability Scanner Report",
        author="SecureScan",
    )
    doc.allowSplitting = 1
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="normal")
    doc.addPageTemplates([PageTemplate(id="Main", frames=[frame])])

    elements: List = []

    # Header band (logo + titles)
    logo = _find_logo()
    header_tbl = Table([[
        Image(logo, width=22*mm, height=22*mm) if logo else Spacer(1, 22*mm),
        Paragraph("<b>SecureScan</b>", H1),
        Paragraph("Website Vulnerability Scanner Report", SM),
    ]], colWidths=[26*mm, 100*mm, 40*mm])
    header_tbl.setStyle(TableStyle([
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("ALIGN", (2,0), (2,0), "RIGHT"),
    ]))
    divider = Table([[""]], colWidths=[166*mm], rowHeights=[1*mm])
    divider.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,-1), colors.HexColor("#111827"))]))
    elements += [header_tbl, Spacer(1, 3*mm), divider, Spacer(1, 4*mm)]

    # Summary
    meta = scan_results.get("meta", {})
    summary = scan_results.get("summary", {})
    counts  = summary.get("counts", {}) or {}
    overall = (summary.get("overall_risk") or "Unknown")

    chips = [
        _badge(f"Critical: {counts.get('Critical', 0)}", SEV_COLORS["Critical"]),
        _badge(f"High: {counts.get('High', 0)}", SEV_COLORS["High"]),
        _badge(f"Medium: {counts.get('Medium', 0)}", SEV_COLORS["Medium"]),
        _badge(f"Low: {counts.get('Low', 0)}", SEV_COLORS["Low"]),
        _badge(f"Info: {counts.get('Info', 0)}", SEV_COLORS["Info"]),
    ]
    chips_tbl = Table([chips], colWidths=[36*mm]*5, hAlign="LEFT")

    info_tbl = Table([
        [Paragraph(f"<b>Overall risk level:</b> {overall}", P)],
        [chips_tbl],
        [Spacer(1, 2*mm)],
        [Table([
            ["Target:",        meta.get("target_url", "—")],
            ["Start time:",    meta.get("started_at", "—")],
            ["Finish time:",   meta.get("finished_at", "—")],
            ["Scan duration:", meta.get("duration", "—")],
            ["Scan status:",   meta.get("status", "—")],
            ["Findings:",      str(sum(counts.values()) if counts else 0)],
            ["Tested:",        ", ".join(CAT_TITLES.get(c, c) for c in (meta.get("categories") or [])) or "Vulnerability scan"],
            ["Confidence:",    " · ".join(f"{k.title()}: {v}" for k, v in (summary.get("by_confidence") or {}).items()) or "—"],
        ], colWidths=[35*mm, 120*mm])]
    ], colWidths=[166*mm])
    info_tbl.setStyle(TableStyle([("VALIGN", (0,0), (-1,-1), "TOP")]))
    elements += [info_tbl, Spacer(1, 6*mm)]

    total = sum(counts.values()) if counts else 0
    elements += [
        _rating_row("Critical:", counts.get("Critical", 0), total, SEV_COLORS["Critical"]),
        _rating_row("High:",     counts.get("High", 0),     total, SEV_COLORS["High"]),
        _rating_row("Medium:",   counts.get("Medium", 0),   total, SEV_COLORS["Medium"]),
        _rating_row("Low:",      counts.get("Low", 0),      total, SEV_COLORS["Low"]),
        _rating_row("Info:",     counts.get("Info", 0),     total, SEV_COLORS["Info"]),
        Spacer(1, 6*mm),
        _section_title("Findings"),
    ]

    # Findings: per test category, then grouped by vuln_type
    findings: List[Dict[str, Any]] = scan_results.get("findings", []) or []
    if not findings:
        elements.append(Paragraph("No vulnerabilities were found.", P))
    by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        by_cat.setdefault(f.get("category") or "security", []).append(f)
    order = ["SQL Injection (errors)", "Reflected XSS", "Local File Inclusion", "Open Redirect", "Command Injection", "NoSQL Injection", "SSTI", "CORS Misconfig", "Sensitive Info Disclosure", "Security Headers", "Insecure Cookie", "Directory Indexing"]
    for cat in CAT_ORDER + [c for c in by_cat if c not in CAT_ORDER]:
        if cat not in by_cat:
            continue
        cat_items = by_cat[cat]
        if len(by_cat) > 1 or cat != "security":
            elements += [Spacer(1, 3*mm), Paragraph(f"<b>{_esc(CAT_TITLES.get(cat, cat.title()))}</b> ({len(cat_items)})", H2)]
        if cat == "load":
            elements += _load_section(cat_items)
            cat_items = [f for f in cat_items if not (f.get("vuln_type") or "").startswith("Load step")]
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for f in cat_items:
            grouped.setdefault(f.get("vuln_type") or "Other", []).append(f)
        for k in order + [g for g in grouped.keys() if g not in order]:
            if k not in grouped: continue
            items = grouped[k]
            elements += [Spacer(1, 2*mm), _section_title(k)]

            rows = [["#", "Severity", "Confidence", "URL", "Payload", "Evidence"]]
            for i, f in enumerate(items, 1):
                sev = (f.get("severity") or "Info").title()
                rows.append([
                    str(i),
                    Paragraph(f"<b>{_esc(sev)}</b>", P),
                    _p((f.get("confidence") or "potential").title()),
                    _plink(f.get("proof_url") or f.get("url")),
                    _p((f.get("payload") or "")[:160]),
                    _p(f.get("evidence") or ""),
                ])

            tbl = Table(rows, colWidths=[8*mm, 18*mm, 20*mm, 46*mm, 24*mm, 50*mm], repeatRows=1, hAlign="LEFT")
            tbl.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#E8F4FD")),
                ("TEXTCOLOR", (0,0), (-1,0), colors.HexColor("#111827")),
                ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
                ("FONTSIZE", (0,0), (-1,0), 9),
                ("WORDWRAP", (0,0), (-1,-1), True),
                ("VALIGN", (0,0), (-1,-1), "TOP"),
                ("GRID", (0,0), (-1,-1), 0.25, colors.HexColor("#E5E7EB")),
                ("LEFTPADDING", (0,0), (-1,-1), 4),
                ("RIGHTPADDING",(0,0), (-1,-1), 4),
            ]))
            # highlight severity text color per row
            for r in range(1, len(rows)):
                sev_txt = (items[r-1].get("severity") or "Info").title()
                color = SEV_COLORS.get(sev_txt, SEV_COLORS["Info"])
                tbl.setStyle(TableStyle([
                    ("TEXTCOLOR", (1,r), (1,r), color),
                    ("FONTNAME",  (1,r), (1,r), "Helvetica-Bold"),
                ]))

            elements += [tbl, Spacer(1, 3*mm)]

    # Appendix: Payloads Used
    payloads_used: Dict[str, List[str]] = scan_results.get("payloads_used", {}) or {}
    if payloads_used:
        elements += [PageBreak(), _section_title("Payloads Used")]
        for fam, plist in sorted(payloads_used.items(), key=lambda kv: kv[0].lower()):
            elements.append(Paragraph(fam, SM))
            rows = [["#", "Payload"]]
            for i, p in enumerate(plist, 1):
                rows.append([str(i), _esc(p if p else "")[:220]])
            t = Table(rows, colWidths=[8*mm, 158*mm], repeatRows=1)
            t.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#DCFCE7")),
                ("TEXTCOLOR", (0,0), (-1,0), colors.HexColor("#111827")),
                ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
                ("FONTSIZE", (0,0), (-1,0), 9),
                ("GRID", (0,0), (-1,-1), 0.25, colors.HexColor("#E5E7EB")),
                ("VALIGN", (0,0), (-1,-1), "TOP"),
                ("FONTSIZE", (0,1), (-1,-1), 8),
            ]))
            elements += [t, Spacer(1, 3*mm)]

    # About page
    elements += [
        PageBreak(),
        _section_title("About this report"),
        Paragraph("This report is generated by SecureScan. It includes a clear summary and grouped findings with evidence.", P),
        Paragraph("Logo loaded from frontend/public/logo.png.", SM),
    ]

    doc.build(elements)
    with open(filename, "rb") as f:
        return f.read()