"""
Forensic Report Generator (PDF, JSON, TXT).
"""
import io
import json
from typing import Dict, Any
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas


def generate_txt_report(analysis: Dict[str, Any]) -> str:
    """Generate a plain-text forensic investigation report."""
    lines = [
        "=" * 72,
        "SHADOWSCAN - DIGITAL FORENSICS INVESTIGATION REPORT",
        "Tagline: Every File Has a Story. Reveal What's Hidden.",
        "=" * 72,
        f"Analysis ID     : {analysis.get('analysis_id')}",
        f"File Name       : {analysis.get('file_name')}",
        f"File Type       : {analysis.get('file_type')} ({analysis.get('mime_type')})",
        f"File Size       : {analysis.get('file_size')} bytes",
        f"SHA-256 Hash    : {analysis.get('sha256_hash')}",
        f"File Signature  : {analysis.get('file_signature')} (Match: {analysis.get('signature_match')})",
        f"Analysis Date   : {analysis.get('analysis_date')}",
        f"Overall Risk    : {analysis.get('overall_risk')} (Score: {analysis.get('risk_score')}/100)",
        "-" * 72,
        "DETECTION SUMMARY",
        f"  Hidden Content Status  : {analysis.get('hidden_content_status')}",
        f"  Metadata Status        : {analysis.get('metadata_status')}",
        f"  Embedded Object Status : {analysis.get('embedded_object_status')}",
        f"  Analysis Completeness  : {analysis.get('analysis_completeness')}",
        "-" * 72,
        f"FINDINGS ({len(analysis.get('findings', []))})",
    ]
    for f in analysis.get("findings", []):
        status = "CONFIRMED" if f.get("is_confirmed") else "HEURISTIC"
        lines.append(
            f"  [{f.get('severity')}] ({status}, {f.get('confidence')}% conf) {f.get('detection_name')}"
        )
        lines.append(f"    Description : {f.get('description')}")
        lines.append(f"    Evidence    : {f.get('evidence')}")
        if f.get("byte_offset") is not None:
            lines.append(f"    Byte Offset : 0x{f.get('byte_offset'):X}")
        lines.append("")

    lines.append("-" * 72)
    lines.append(f"MITRE ATT&CK MAPPINGS ({len(analysis.get('mitre_mappings', []))})")
    for m in analysis.get("mitre_mappings", []):
        lines.append(f"  {m.get('technique_id')} - {m.get('technique_name')} [{m.get('tactic')}]")
        lines.append(f"    Relationship: {m.get('relationship')}")
        lines.append(f"    Reference   : {m.get('mitre_url')}")

    lines.append("-" * 72)
    lines.append("DISCLAIMER: SHADOWSCAN is an assistive forensic tool and cannot guarantee")
    lines.append("detection of every hidden payload or malware sample.")
    lines.append("=" * 72)
    return "\n".join(lines)


def generate_pdf_report(analysis: Dict[str, Any]) -> bytes:
    """Generate a PDF forensic investigation report using ReportLab."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter
    y = height - 50

    def draw_line(text: str, font="Helvetica", size=10, step=15):
        nonlocal y
        if y < 60:
            c.showPage()
            y = height - 50
        c.setFont(font, size)
        c.drawString(45, y, text[:95])
        y -= step

    draw_line("SHADOWSCAN - FORENSIC INVESTIGATION REPORT", "Helvetica-Bold", 14, 22)
    draw_line(f"Analysis ID: {analysis.get('analysis_id')}  |  Date: {analysis.get('analysis_date')}", "Helvetica", 9, 14)
    draw_line(f"File: {analysis.get('file_name')} ({analysis.get('file_size')} bytes)", "Helvetica-Bold", 10, 14)
    draw_line(f"SHA-256: {analysis.get('sha256_hash')}", "Courier", 8, 14)
    draw_line(f"Type: {analysis.get('file_type')} | MIME: {analysis.get('mime_type')} | Risk: {analysis.get('overall_risk')} ({analysis.get('risk_score')}/100)", "Helvetica-Bold", 10, 20)

    draw_line("FINDINGS:", "Helvetica-Bold", 11, 16)
    findings = analysis.get("findings", [])
    if not findings:
        draw_line("  No suspicious findings detected.", "Helvetica", 10, 15)
    for f in findings:
        tag = "CONFIRMED" if f.get("is_confirmed") else "HEURISTIC"
        draw_line(f"[{f.get('severity')}] ({tag}) {f.get('detection_name')}", "Helvetica-Bold", 9, 13)
        draw_line(f"  {f.get('description')}", "Helvetica", 8, 12)
        draw_line(f"  Evidence: {f.get('evidence')}", "Courier", 8, 15)

    mitre = analysis.get("mitre_mappings", [])
    if mitre:
        draw_line("MITRE ATT&CK MAPPINGS:", "Helvetica-Bold", 11, 16)
        for m in mitre:
            draw_line(f"  {m.get('technique_id')} - {m.get('technique_name')} ({m.get('tactic')})", "Helvetica-Bold", 9, 13)
            draw_line(f"  {m.get('relationship')}", "Helvetica", 8, 15)

    c.save()
    buf.seek(0)
    return buf.read()


def generate_comparison_pdf(diff_data: Dict[str, Any]) -> bytes:
    """Generate a PDF report for File Comparison & Difference Analysis."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter
    y = height - 50

    def draw_line(text: str, font="Helvetica", size=10, step=15):
        nonlocal y
        if y < 60:
            c.showPage()
            y = height - 50
        c.setFont(font, size)
        c.drawString(45, y, text[:95])
        y -= step

    draw_line("SHADOWSCAN - FILE COMPARISON & DIFFERENCE REPORT", "Helvetica-Bold", 14, 22)
    orig = diff_data.get("original", {})
    mod = diff_data.get("modified", {})
    draw_line(f"Original: {orig.get('file_name')} ({orig.get('file_size')} B)", "Helvetica", 10, 14)
    draw_line(f"  SHA-256: {orig.get('sha256')}", "Courier", 8, 14)
    draw_line(f"Modified: {mod.get('file_name')} ({mod.get('file_size')} B)", "Helvetica", 10, 14)
    draw_line(f"  SHA-256: {mod.get('sha256')}", "Courier", 8, 14)
    draw_line(f"Hash Match: {diff_data.get('hash_match')} | Size Delta: {diff_data.get('size_delta')} bytes", "Helvetica-Bold", 10, 18)
    draw_line(f"Summary: {diff_data.get('summary')}", "Helvetica", 9, 18)

    for reg in diff_data.get("modified_regions", [])[:25]:
        draw_line(f"Modified @ {reg.get('offset_hex')} ({reg.get('length')} B): {reg.get('original_hex')} -> {reg.get('modified_hex')}", "Courier", 8, 13)

    c.save()
    buf.seek(0)
    return buf.read()
