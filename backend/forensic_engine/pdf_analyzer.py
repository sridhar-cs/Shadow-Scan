"""
PDF Forensics Analyzer.
Uses PyMuPDF (fitz) in read-only mode; never executes PDF JavaScript or Launch actions.
"""
import re
from typing import List, Tuple, Dict, Any
import fitz  # PyMuPDF
from .models import Finding, ExtractedItem


def analyze_pdf(data: bytes) -> Tuple[List[Finding], List[ExtractedItem], Dict[str, Any]]:
    """Inspect PDF structure, metadata, embedded files, JavaScript, OpenAction, and links."""
    findings: List[Finding] = []
    extracted: List[ExtractedItem] = []
    metadata: Dict[str, Any] = {}

    try:
        doc = fitz.open(stream=data, filetype="pdf")
        metadata["page_count"] = len(doc)
        metadata["is_encrypted"] = doc.is_encrypted
        metadata["pdf_metadata"] = {k: str(v) for k, v in (doc.metadata or {}).items() if v}

        # 1. Embedded files
        emb_count = doc.embfile_count()
        metadata["embedded_file_count"] = emb_count
        if emb_count > 0:
            emb_names = doc.embfile_names()
            for name in emb_names[:10]:
                findings.append(
                    Finding(
                        detection_name=f"Embedded File in PDF ({name})",
                        description=f"PDF contains an embedded file attachment named '{name}'.",
                        evidence=f"Embedded file: {name}",
                        file_location=f"PDF EmbeddedFiles/{name}",
                        severity="High",
                        confidence=98,
                        detection_method="Structural Analysis",
                        is_confirmed=True,
                        threat_category="Potential Malware Delivery",
                    )
                )
                try:
                    emb_bytes = doc.embfile_get(name)
                    preview = emb_bytes[:256].decode("utf-8", errors="replace")
                    extracted.append(
                        ExtractedItem(
                            content=preview,
                            raw_hex_preview=emb_bytes[:64].hex(),
                            content_type="Embedded File",
                            file_location=f"PDF EmbeddedFiles/{name}",
                            extraction_method="PyMuPDF EmbeddedFile Extractor",
                            detection_technique="PDF Structure Inspection",
                            confidence=98,
                            extraction_status="Extracted" if len(emb_bytes) <= 256 else "Partial",
                        )
                    )
                except Exception:
                    pass

        # 2. Raw PDF keyword scan for /JavaScript, /JS, /OpenAction, /Launch, /AA
        raw_checks = [
            (rb"/JavaScript\b|/JS\b", "PDF JavaScript Indicator", "High", "Suspicious Embedded Script"),
            (rb"/OpenAction\b", "PDF OpenAction Trigger", "High", "Potential Malware Delivery"),
            (rb"/Launch\b", "PDF Launch Action", "Critical", "Potential Malware Delivery"),
            (rb"/AA\b", "PDF Additional Actions (/AA)", "Medium", "Suspicious Embedded Script"),
        ]
        for pattern, title, sev, cat in raw_checks:
            m = re.search(pattern, data)
            if m:
                offset = m.start()
                ctx = data[max(0, offset - 32) : min(len(data), offset + 128)].decode("utf-8", errors="replace")
                findings.append(
                    Finding(
                        detection_name=title,
                        description=f"PDF contains '{m.group(0).decode('ascii', errors='replace')}' action/keyword, which can trigger automatic behavior when opened.",
                        evidence=ctx[:160],
                        byte_offset=offset,
                        byte_end=offset + len(m.group(0)),
                        file_location=f"PDF Object Stream (0x{offset:X})",
                        severity=sev,
                        confidence=92,
                        detection_method="Confirmed Signature",
                        is_confirmed=True,
                        threat_category=cat,
                    )
                )
                extracted.append(
                    ExtractedItem(
                        content=ctx,
                        content_type="Script",
                        file_location=f"Offset 0x{offset:X}",
                        byte_offset=offset,
                        byte_end=offset + len(m.group(0)),
                        extraction_method="PDF Keyword Context Carving",
                        detection_technique="PDF Raw Stream Scan",
                        confidence=92,
                        extraction_status="Extracted",
                    )
                )

        # 3. Suspicious Links & Annotations
        urls = set()
        for page_num in range(min(len(doc), 50)):
            page = doc[page_num]
            for link in page.get_links():
                uri = link.get("uri")
                if uri:
                    urls.add(uri)
        if urls:
            metadata["extracted_urls"] = list(urls)[:20]
            findings.append(
                Finding(
                    detection_name="External URLs in PDF",
                    description=f"Found {len(urls)} external URI link(s) in PDF annotations.",
                    evidence=", ".join(list(urls)[:5]),
                    file_location="PDF Link Annotations",
                    severity="Informational",
                    confidence=95,
                    detection_method="Structural Analysis",
                    is_confirmed=True,
                    threat_category="Phishing-Related Content",
                )
            )

        doc.close()
    except Exception as exc:
        metadata["parse_error"] = str(exc)

    return findings, extracted, metadata
