"""
Office Document Forensics Analyzer (DOCX, XLSX, PPTX).
Inspects OOXML ZIP structure safely; never executes macros.
"""
import io
import zipfile
import re
from typing import List, Tuple, Dict, Any
from .models import Finding, ExtractedItem


def analyze_office_document(data: bytes, ext: str) -> Tuple[List[Finding], List[ExtractedItem], Dict[str, Any]]:
    """Inspect OOXML package for macros, external relationships, and embedded objects."""
    findings: List[Finding] = []
    extracted: List[ExtractedItem] = []
    metadata: Dict[str, Any] = {"office_format": ext}

    if not zipfile.is_zipfile(io.BytesIO(data)):
        metadata["note"] = "Not a valid OOXML ZIP container (legacy binary Office format or malformed)."
        return findings, extracted, metadata

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = zf.namelist()
            metadata["internal_file_count"] = len(names)

            # 1. Macro indicator (vbaProject.bin)
            macro_files = [n for n in names if "vbaproject.bin" in n.lower()]
            for mf in macro_files:
                findings.append(
                    Finding(
                        detection_name="VBA Macro Project Detected",
                        description=f"Office document contains '{mf}', indicating embedded VBA macros.",
                        evidence=f"Archive member: {mf}",
                        file_location=f"OOXML:{mf}",
                        severity="High",
                        confidence=99,
                        detection_method="Confirmed Signature",
                        is_confirmed=True,
                        threat_category="Potential Malware Delivery",
                    )
                )

            # 2. Embedded objects
            embedded = [n for n in names if "/embeddings/" in n.lower()]
            for emb in embedded[:10]:
                findings.append(
                    Finding(
                        detection_name=f"Embedded Object ({emb.rsplit('/', 1)[-1]})",
                        description=f"Document contains an embedded binary/OLE object at '{emb}'.",
                        evidence=f"OOXML member: {emb}",
                        file_location=f"OOXML:{emb}",
                        severity="Medium",
                        confidence=95,
                        detection_method="Structural Analysis",
                        is_confirmed=True,
                        threat_category="Data Concealment",
                    )
                )

            # 3. External relationships (.rels)
            rels_files = [n for n in names if n.endswith(".rels")]
            external_urls = []
            for rf in rels_files:
                try:
                    content = zf.read(rf).decode("utf-8", errors="replace")
                    if 'TargetMode="External"' in content or "TargetMode='External'" in content:
                        urls = re.findall(r'Target="([^"]+)"', content)
                        external_urls.extend(urls)
                except Exception:
                    continue

            if external_urls:
                metadata["external_relationships"] = external_urls[:20]
                findings.append(
                    Finding(
                        detection_name="External Relationship Targets",
                        description=f"Document references {len(external_urls)} external relationship URL(s), which may be used for remote template injection or tracking.",
                        evidence=", ".join(external_urls[:5]),
                        file_location="OOXML .rels",
                        severity="Medium",
                        confidence=90,
                        detection_method="Structural Analysis",
                        is_confirmed=True,
                        threat_category="Phishing-Related Content",
                    )
                )
                extracted.append(
                    ExtractedItem(
                        content="\n".join(external_urls[:20]),
                        content_type="Text",
                        file_location="OOXML _rels/*.rels",
                        extraction_method="OOXML Relationship Parser",
                        detection_technique="XML External Target Scan",
                        confidence=90,
                        extraction_status="Extracted",
                    )
                )

    except Exception as exc:
        metadata["parse_error"] = str(exc)

    return findings, extracted, metadata
