# backend/routes/report_routes.py
from __future__ import annotations

from io import BytesIO
from typing import Dict, List, Optional
from datetime import timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from database.db import get_db
from database.models import Scan, Finding, User
from auth.auth import get_current_user
from scanner.core import compute_summary  # আমরা robust ভাবে try/except সহ ইউজ করব
from reports.pdf_generator import generate_pdf_report  # <-- মেইন রিপোর্ট জেনারেটর



router = APIRouter(prefix="/api/reports", tags=["reports"])


def _duration_str(start, end) -> Optional[str]:
    """datetime -> human string (e.g., '2 m 17 s')."""
    try:
        if start and end:
            if start.tzinfo is None:
                start = start.replace(tzinfo=timezone.utc)
            if end.tzinfo is None:
                end = end.replace(tzinfo=timezone.utc)
            sec = int((end - start).total_seconds())
            m, s = divmod(sec, 60)
            h, m = divmod(m, 60)
            if h:
                return f"{h} h {m} m {s} s"
            if m:
                return f"{m} m {s} s"
            return f"{s} s"
    except Exception:
        pass
    return None


def _counts_from_findings(findings: List[Finding]) -> Dict[str, int]:
    """Lowercase severity -> titlecase counts dict compatible with generator."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = (f.severity or "info").lower()
        if sev not in counts:
            sev = "info"
        counts[sev] += 1
    # map to titlecase keys expected by generator
    return {
        "Critical": counts["critical"],
        "High": counts["high"],
        "Medium": counts["medium"],
        "Low": counts["low"],
        "Info": counts["info"],
    }


def _overall_from_counts(counts: Dict[str, int]) -> str:
    """Pick the highest nonzero severity as overall."""
    for k in ("Critical", "High", "Medium", "Low"):
        if counts.get(k, 0) > 0:
            return k
    return "Info"


@router.get("/{scan_id}/pdf")
def download_report(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # 1) Scan ownership & existence
    scan: Optional[Scan] = (
        db.query(Scan)
        .filter(Scan.id == scan_id, Scan.owner_id == current_user.id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    # 2) Findings load
    findings: List[Finding] = (
        db.query(Finding)
        .filter(Finding.scan_id == scan_id)
        .order_by(Finding.severity.desc(), Finding.id.desc())
        .all()
    )

    # 3) Summary (robust: try various signatures/fields)
    summary: Dict = {}
    try:
        # কিছু প্রোজেক্টে compute_summary(db, scan_id)
        summary = compute_summary(db, scan_id)  # type: ignore
    except TypeError:
        try:
            # আবার কিছুতে compute_summary(findings)
            summary = compute_summary(findings)  # type: ignore
        except Exception:
            summary = {}

    # counts normalize
    counts_titlecase: Dict[str, int]
    if summary and "counts" in summary:
        c = summary["counts"]
        # counts key গুলো কখনও lowercase/uppercase মিক্স হতে পারে—normalize করি
        counts_titlecase = {
            "Critical": c.get("Critical", c.get("critical", 0)),
            "High": c.get("High", c.get("high", 0)),
            "Medium": c.get("Medium", c.get("medium", 0)),
            "Low": c.get("Low", c.get("low", 0)),
            "Info": c.get("Info", c.get("info", 0)),
        }
    else:
        counts_titlecase = _counts_from_findings(findings)

    # overall normalize
    overall = (
        summary.get("overall_risk")
        or summary.get("severity")
        or _overall_from_counts(counts_titlecase)
    )
    overall = str(overall).title()

    # 4) Payload appendix (optional)
    payloads_used: Dict[str, List[str]] = {}
    for f in findings:
        fam = f.vuln_type or "Other"
        if f.payload and (f.category or "security") in ("security", "infra"):  # load / perf payloads are data, not attacks
            payloads_used.setdefault(fam, [])
            if f.payload not in payloads_used[fam]:
                payloads_used[fam].append(f.payload)

    # 5) scan_results dict — generator.py এর ফরম্যাট
    started = getattr(scan, "created_at", None)
    finished = getattr(scan, "updated_at", None)
    duration_str = _duration_str(started, finished)

    scan_results = {
        "meta": {
            "target_url": scan.target_url,
            "started_at": started.isoformat() if started else None,
            "finished_at": finished.isoformat() if finished else None,
            "duration": duration_str,
            "tests_performed": len(findings),
            "status": (scan.status or "Finished"),
            "categories": [c for c in (getattr(scan, "categories", None) or "").split(",") if c],
        },
        "summary": {
            "overall_risk": overall,
            "counts": counts_titlecase,
            "by_confidence": {
                k: sum(1 for f in findings if (f.confidence or "potential") == k) for k in ("confirmed", "potential", "info")
            },
        },
        "findings": [
            {
                "vuln_type": f.vuln_type,
                "severity": f.severity,
                "url": f.proof_url,
                "payload": f.payload,
                "evidence": f.evidence,
                "category": f.category or "security",
                "confidence": f.confidence or "potential",
            }
            for f in findings
        ],
        "payloads_used": payloads_used,  # রাখতে না চাইলে বাদ দিতে পারো
        "scanner": {"name": "SecureScan", "version": "0.2.0"},
        "scan_id": scan.id,
    }

    # 6) Generate & return
    pdf_bytes = generate_pdf_report(
        scan_results, filename=f"SecureScan_Report_{scan.id}.pdf"
    )
    return StreamingResponse(
        BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="SecureScan_Report_{scan.id}.pdf"'
        },
    )
