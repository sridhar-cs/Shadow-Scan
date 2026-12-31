"""
SHADOWSCAN FastAPI Backend Server.
Provides REST API for file forensics, hidden content extraction, interactive hex viewing,
file comparison, MITRE ATT&CK mapping, and forensic report generation.
"""
import hashlib
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any

from fastapi import FastAPI, File, UploadFile, HTTPException, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, JSONResponse

import shutil
from database import init_db, save_analysis, list_analyses, get_analysis, delete_analysis, clear_all_analyses
from forensic_engine.models import AnalysisResult, Finding, ExtractedItem, TechniqueResult
from forensic_engine.content_classifier import classify_recovered_content
from forensic_engine.signature_analyzer import detect_file_signature, analyze_signatures_and_appended
from forensic_engine.steganography_analyzer import analyze_entropy_and_stego
from forensic_engine.image_analyzer import analyze_image
from forensic_engine.pdf_analyzer import analyze_pdf
from forensic_engine.document_analyzer import analyze_office_document
from forensic_engine.audio_analyzer import analyze_audio
from forensic_engine.video_analyzer import analyze_video
from forensic_engine.archive_analyzer import analyze_archive
from forensic_engine.risk_engine import evaluate_risk, generate_ai_explanations, map_mitre_attack
from forensic_engine.hex_analyzer import get_hex_page, search_hex_or_ascii
from forensic_engine.diff_analyzer import compare_files
from forensic_engine.report_generator import generate_txt_report, generate_pdf_report, generate_comparison_pdf

MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB

app = FastAPI(
    title="SHADOWSCAN API",
    description="AI-Powered Hidden Content & Payload Forensics Platform",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

init_db()


def _sanitize_filename(name: str) -> str:
    base = os.path.basename(name or "uploaded_file")
    return re.sub(r"[^A-Za-z0-9._-]", "_", base)[:120]


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "SHADOWSCAN Forensic Engine", "version": "1.0.0"}


@app.post("/api/analyze")
async def analyze_uploaded_file(file: UploadFile = File(...)):
    safe_name = _sanitize_filename(file.filename)
    data = await file.read()

    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(data) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail=f"File exceeds maximum size of {MAX_FILE_SIZE // (1024*1024)} MB.")

    sha256_hash = hashlib.sha256(data).hexdigest()
    sig_info = detect_file_signature(data, safe_name)
    detected_type = sig_info["detected_type"]
    ext = sig_info["extension"]

    findings: List[Finding] = []
    extracted: List[ExtractedItem] = []
    metadata_summary: Dict[str, Any] = {}
    unavailable_checks: List[str] = []

    # 1. Signature, Polyglot, Appended Data & String Scan
    sig_findings, sig_extracted = analyze_signatures_and_appended(data, safe_name, sig_info)
    findings.extend(sig_findings)
    extracted.extend(sig_extracted)

    # 2. Entropy & Steganography
    stego_findings, stego_extracted, stego_meta = analyze_entropy_and_stego(data, detected_type)
    findings.extend(stego_findings)
    extracted.extend(stego_extracted)
    metadata_summary.update(stego_meta)

    # 3. Format-specific forensic modules
    if detected_type in ("PNG", "JPG", "GIF", "BMP", "TIFF", "WEBP"):
        f, e, m = analyze_image(data)
        findings.extend(f)
        extracted.extend(e)
        metadata_summary["image"] = m
    elif detected_type == "PDF":
        f, e, m = analyze_pdf(data)
        findings.extend(f)
        extracted.extend(e)
        metadata_summary["pdf"] = m
    elif ext in ("DOCX", "XLSX", "PPTX") or (detected_type == "ZIP" and ext in ("DOCX", "XLSX", "PPTX")):
        f, e, m = analyze_office_document(data, ext)
        findings.extend(f)
        extracted.extend(e)
        metadata_summary["office"] = m
    elif detected_type in ("MP3", "WAV", "FLAC", "OGG"):
        f, e, m = analyze_audio(data, safe_name)
        findings.extend(f)
        extracted.extend(e)
        metadata_summary["audio"] = m
    elif detected_type in ("MP4", "AVI", "MOV", "MKV"):
        with tempfile.NamedTemporaryFile(delete=False, suffix=f".{detected_type.lower()}") as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        try:
            f, e, m, unavail = analyze_video(tmp_path, data)
            findings.extend(f)
            extracted.extend(e)
            metadata_summary["video"] = m
            unavailable_checks.extend(unavail)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
    elif detected_type in ("ZIP", "TAR", "GZ"):
        f, e, m = analyze_archive(data, detected_type)
        findings.extend(f)
        extracted.extend(e)
        metadata_summary["archive"] = m

    # 4. Classify recovered content & build Multi-Technique Matrix
    for item in extracted:
        if item.content_type in ("Text", "Script"):
            item.content_type = classify_recovered_content(item.content)

    is_img = detected_type in ("PNG", "JPG", "GIF", "BMP", "TIFF", "WEBP")
    is_audio = detected_type in ("MP3", "WAV", "FLAC", "OGG")
    is_video = detected_type in ("MP4", "AVI", "MOV", "MKV")
    is_pdf = detected_type == "PDF"
    is_archive = detected_type in ("ZIP", "TAR", "GZ")

    def _has_finding(substr: str) -> bool:
        return any(substr.lower() in f.detection_name.lower() for f in findings)

    technique_results: List[TechniqueResult] = [
        TechniqueResult(
            technique="Magic Byte / Signature Analysis",
            compatibility="Supported",
            detection="Detected" if not sig_info["signature_match"] or _has_finding("Embedded") else "Not Detected",
            extraction="Success" if _has_finding("Embedded") else "N/A",
            evidence=sig_info["signature_description"],
        ),
        TechniqueResult(
            technique="Appended Data (EOF) Detection",
            compatibility="Supported" if detected_type in ("PNG", "JPG", "PDF") else "Not Applicable",
            detection="Detected" if _has_finding("Appended Data") else ("Not Detected" if detected_type in ("PNG", "JPG", "PDF") else "Skipped"),
            extraction="Success" if _has_finding("Appended Data") else "N/A",
            evidence="Checked post-EOF byte boundaries",
        ),
        TechniqueResult(
            technique="Sequential LSB Steganography",
            compatibility="Supported" if detected_type in ("PNG", "BMP", "TIFF") else "Not Applicable",
            detection="Detected" if _has_finding("LSB Steganography") else ("Suspected" if _has_finding("LSB Uniformity") else ("Not Detected" if detected_type in ("PNG", "BMP", "TIFF") else "Skipped")),
            extraction="Success" if _has_finding("LSB Steganography") else ("Failed" if _has_finding("LSB Uniformity") else "N/A"),
            evidence="RGB pixel LSB bit-plane inspection",
        ),
        TechniqueResult(
            technique="Entropy & Statistical Anomaly",
            compatibility="Supported",
            detection="Suspected" if _has_finding("Entropy") else "Not Detected",
            extraction="N/A",
            evidence=f"Shannon entropy: {metadata_summary.get('shannon_entropy', 'N/A')}/8.0",
        ),
        TechniqueResult(
            technique="Metadata-Based Hidden Data",
            compatibility="Supported" if (is_img or is_audio or is_pdf or is_video) else "Not Applicable",
            detection="Detected" if any(f.threat_category == "Suspicious Metadata" for f in findings) else ("Not Detected" if (is_img or is_audio or is_pdf or is_video) else "Skipped"),
            extraction="Success" if any(e.content_type == "Metadata" for e in extracted) else "N/A",
            evidence="EXIF / ID3 / PDF / Container tags",
        ),
        TechniqueResult(
            technique="PDF Object & Stream Analysis",
            compatibility="Supported" if is_pdf else "Not Applicable",
            detection="Detected" if (is_pdf and (_has_finding("PDF") or _has_finding("Embedded File"))) else ("Not Detected" if is_pdf else "Skipped"),
            extraction="Success" if (is_pdf and extracted) else "N/A",
            evidence="PyMuPDF /JS, /OpenAction, /Launch, EmbeddedFiles",
        ),
        TechniqueResult(
            technique="Archive & OOXML Structure",
            compatibility="Supported" if (is_archive or ext in ("DOCX", "XLSX", "PPTX")) else "Not Applicable",
            detection="Detected" if ((is_archive or ext in ("DOCX", "XLSX", "PPTX")) and findings) else ("Not Detected" if (is_archive or ext in ("DOCX", "XLSX", "PPTX")) else "Skipped"),
            extraction="Success" if ((is_archive or ext in ("DOCX", "XLSX", "PPTX")) and extracted) else "N/A",
            evidence="In-memory ZIP/TAR central directory & .rels",
        ),
        TechniqueResult(
            technique="External Tools (ExifTool / Binwalk / Steghide)",
            compatibility="Available" if any(shutil.which(t) for t in ("exiftool", "binwalk", "steghide", "zsteg")) else "Unavailable",
            detection="Skipped",
            extraction="N/A",
            evidence="Checked host PATH; missing tools skipped gracefully",
        ),
    ]

    # 5. Risk Classification, AI Explanations & MITRE ATT&CK Mapping
    overall_risk, risk_score = evaluate_risk(findings)
    ai_explanations = generate_ai_explanations(findings)
    mitre_mappings = map_mitre_attack(findings)

    hidden_status = "Detected" if extracted else "None Detected"
    meta_status = "Suspicious" if any(f.threat_category == "Suspicious Metadata" for f in findings) else "Normal"
    emb_status = "Detected" if any("Embedded" in f.detection_name for f in findings) else "None Detected"
    completeness = "Complete" if not unavailable_checks else "Partial (Optional tools missing)"

    analysis_id = f"SHD-{uuid.uuid4().hex[:10].upper()}"
    result = AnalysisResult(
        analysis_id=analysis_id,
        file_name=safe_name,
        file_type=detected_type if detected_type != "UNKNOWN" else ext,
        detected_extension=ext,
        mime_type=sig_info["mime_type"],
        file_size=len(data),
        sha256_hash=sha256_hash,
        file_signature=sig_info["signature_description"],
        signature_match=sig_info["signature_match"],
        analysis_date=datetime.now(timezone.utc).isoformat(),
        overall_risk=overall_risk,
        risk_score=risk_score,
        hidden_content_status=hidden_status,
        metadata_status=meta_status,
        embedded_object_status=emb_status,
        analysis_completeness=completeness,
        findings=findings,
        extracted_content=extracted,
        ai_explanations=ai_explanations,
        mitre_mappings=mitre_mappings,
        technique_results=technique_results,
        metadata_summary=metadata_summary,
        unavailable_checks=unavailable_checks,
        status="Completed",
    )

    result_dict = result.model_dump()
    save_analysis(result_dict)
    return result_dict


@app.get("/api/history")
def get_history():
    return {"items": list_analyses()}


@app.get("/api/analysis/{analysis_id}")
def get_analysis_detail(analysis_id: str):
    res = get_analysis(analysis_id)
    if not res:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return res


@app.delete("/api/history/{analysis_id}")
def remove_analysis(analysis_id: str):
    ok = delete_analysis(analysis_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return {"deleted": True, "analysis_id": analysis_id}


@app.delete("/api/history")
def clear_history():
    clear_all_analyses()
    return {"cleared": True}


@app.get("/api/report/{analysis_id}/{fmt}")
def download_report(analysis_id: str, fmt: str):
    res = get_analysis(analysis_id)
    if not res:
        raise HTTPException(status_code=404, detail="Analysis not found.")

    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        return JSONResponse(
            content=res,
            headers={"Content-Disposition": f'attachment; filename="{analysis_id}_report.json"'},
        )
    if fmt_lower == "txt":
        txt = generate_txt_report(res)
        return Response(
            content=txt,
            media_type="text/plain",
            headers={"Content-Disposition": f'attachment; filename="{analysis_id}_report.txt"'},
        )
    if fmt_lower == "pdf":
        pdf_bytes = generate_pdf_report(res)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{analysis_id}_report.pdf"'},
        )
    raise HTTPException(status_code=400, detail="Unsupported report format. Use pdf, json, or txt.")


@app.post("/api/hex/view")
async def hex_view_endpoint(
    file: UploadFile = File(...),
    offset: int = Form(0),
    limit: int = Form(512),
):
    data = await file.read()
    if len(data) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="File too large.")
    return get_hex_page(data, offset=offset, limit=min(limit, 2048))


@app.post("/api/hex/search")
async def hex_search_endpoint(
    file: UploadFile = File(...),
    query: str = Form(...),
    mode: str = Form("ascii"),
):
    data = await file.read()
    if len(data) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="File too large.")
    matches = search_hex_or_ascii(data, query=query, mode=mode)
    return {"matches": matches, "count": len(matches)}


@app.post("/api/compare")
async def compare_files_endpoint(
    original_file: UploadFile = File(...),
    modified_file: UploadFile = File(...),
):
    orig_bytes = await original_file.read()
    mod_bytes = await modified_file.read()
    if len(orig_bytes) > MAX_FILE_SIZE or len(mod_bytes) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="One or both files exceed max size.")
    return compare_files(
        orig_bytes,
        _sanitize_filename(original_file.filename),
        mod_bytes,
        _sanitize_filename(modified_file.filename),
    )


@app.post("/api/compare/pdf")
async def compare_files_pdf_endpoint(
    original_file: UploadFile = File(...),
    modified_file: UploadFile = File(...),
):
    orig_bytes = await original_file.read()
    mod_bytes = await modified_file.read()
    diff_data = compare_files(
        orig_bytes,
        _sanitize_filename(original_file.filename),
        mod_bytes,
        _sanitize_filename(modified_file.filename),
    )
    pdf_bytes = generate_comparison_pdf(diff_data)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="shadowscan_comparison_report.pdf"'},
    )


@app.post("/api/decrypt")
async def decrypt_payload_endpoint(
    content: str = Form(...),
    key: str = Form(""),
):
    """Attempt safe decoding/decryption of extracted payload using a user-supplied key."""
    import base64
    if not content.strip():
        return {"status": "no_content", "message": "No hidden content was detected in this image."}

    if not key.strip():
        return {
            "status": "key_required",
            "message": "Hidden content was detected, but it could not be decrypted. A valid decryption key or supported decryption method may be required.",
        }

    # Attempt XOR decryption on Base64-decoded or raw UTF-8 bytes
    try:
        try:
            raw = base64.b64decode(content.strip(), validate=True)
        except Exception:
            raw = content.encode("utf-8", errors="ignore")

        key_bytes = key.encode("utf-8")
        decrypted = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(raw))
        text = decrypted.decode("utf-8", errors="strict")
        printable = sum(32 <= ord(c) <= 126 or c in "\r\n\t" for c in text) / max(len(text), 1)
        if printable > 0.80:
            return {
                "status": "decrypted",
                "decrypted_content": text,
                "method": "XOR Key Decryption",
            }
    except Exception:
        pass

    return {
        "status": "failed",
        "message": "Hidden content was detected, but it could not be decrypted. A valid decryption key or supported decryption method may be required.",
    }


@app.get("/api/dashboard/stats")
def dashboard_stats():
    items = list_analyses(limit=500)
    total = len(items)
    clean = sum(1 for i in items if i["overall_risk"] == "Informational" and i["detection_count"] == 0)
    suspicious = sum(1 for i in items if i["overall_risk"] in ("Medium", "Low"))
    high_risk = sum(1 for i in items if i["overall_risk"] in ("Critical", "High"))
    with_hidden = sum(1 for i in items if i["detection_count"] > 0)

    type_dist: Dict[str, int] = {}
    risk_dist: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for i in items:
        ft = i["file_type"]
        type_dist[ft] = type_dist.get(ft, 0) + 1
        rk = i["overall_risk"]
        risk_dist[rk] = risk_dist.get(rk, 0) + 1

    return {
        "overview": {
            "total_files": total,
            "clean_files": clean,
            "suspicious_files": suspicious,
            "files_with_hidden_data": with_hidden,
            "high_risk_findings": high_risk,
        },
        "file_type_distribution": [{"name": k, "value": v} for k, v in type_dist.items()],
        "risk_distribution": [{"name": k, "value": v} for k, v in risk_dist.items()],
        "recent_timeline": items[:10],
    }
