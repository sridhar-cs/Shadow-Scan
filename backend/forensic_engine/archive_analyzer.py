"""
Archive Forensics Analyzer (ZIP, TAR, GZ).
Inspects archive entries without extracting to disk; prevents decompression bombs.
"""
import io
import zipfile
import tarfile
from typing import List, Tuple, Dict, Any
from .models import Finding, ExtractedItem

MAX_UNCOMPRESSED_THRESHOLD = 500 * 1024 * 1024  # 500 MB bomb threshold
SUSPICIOUS_EXTS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".pif"}


def analyze_archive(data: bytes, detected_type: str) -> Tuple[List[Finding], List[ExtractedItem], Dict[str, Any]]:
    """Inspect archive contents safely in memory."""
    findings: List[Finding] = []
    extracted: List[ExtractedItem] = []
    metadata: Dict[str, Any] = {"archive_type": detected_type}

    if detected_type == "ZIP" or zipfile.is_zipfile(io.BytesIO(data)):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                infos = zf.infolist()
                metadata["entry_count"] = len(infos)
                total_uncompressed = sum(i.file_size for i in infos)
                metadata["total_uncompressed_bytes"] = total_uncompressed

                if total_uncompressed > MAX_UNCOMPRESSED_THRESHOLD:
                    findings.append(
                        Finding(
                            detection_name="Potential Decompression Bomb",
                            description=f"Archive reports {total_uncompressed:,} bytes uncompressed, exceeding safe threshold.",
                            evidence=f"Compressed: {len(data):,} B | Uncompressed: {total_uncompressed:,} B",
                            severity="Critical",
                            confidence=90,
                            detection_method="Structural Analysis",
                            is_confirmed=True,
                            threat_category="File Format Manipulation",
                        )
                    )

                entries_list = []
                for info in infos[:50]:
                    entries_list.append(f"{info.filename} ({info.file_size} B)")
                    if info.flag_bits & 0x1:
                        findings.append(
                            Finding(
                                detection_name=f"Password-Protected Archive Entry ({info.filename})",
                                description=f"Archive entry '{info.filename}' is encrypted.",
                                evidence=f"ZIP flag_bits=0x{info.flag_bits:X}",
                                file_location=f"ZIP:{info.filename}",
                                severity="Medium",
                                confidence=99,
                                detection_method="Confirmed Signature",
                                is_confirmed=True,
                                threat_category="Data Concealment",
                            )
                        )
                    lower_name = info.filename.lower()
                    if any(lower_name.endswith(ext) for ext in SUSPICIOUS_EXTS):
                        findings.append(
                            Finding(
                                detection_name=f"Executable/Script Inside Archive ({info.filename})",
                                description=f"Archive contains potentially dangerous file '{info.filename}'.",
                                evidence=f"Entry: {info.filename} ({info.file_size} bytes)",
                                file_location=f"ZIP:{info.filename}",
                                severity="High",
                                confidence=95,
                                detection_method="Confirmed Signature",
                                is_confirmed=True,
                                threat_category="Potential Malware Delivery",
                            )
                        )
                    if lower_name.endswith((".zip", ".tar", ".gz", ".rar", ".7z")):
                        findings.append(
                            Finding(
                                detection_name=f"Nested Archive ({info.filename})",
                                description=f"Archive contains a nested archive '{info.filename}'.",
                                evidence=f"Nested archive: {info.filename}",
                                file_location=f"ZIP:{info.filename}",
                                severity="Low",
                                confidence=95,
                                detection_method="Structural Analysis",
                                is_confirmed=True,
                                threat_category="Data Concealment",
                            )
                        )

                extracted.append(
                    ExtractedItem(
                        content="\n".join(entries_list),
                        content_type="Metadata",
                        file_location="Archive Central Directory",
                        extraction_method="ZipFile Directory Listing",
                        detection_technique="Archive Structure Inspection",
                        confidence=99,
                        extraction_status="Extracted",
                    )
                )
        except Exception as exc:
            metadata["parse_error"] = str(exc)

    elif detected_type in ("TAR", "GZ"):
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                members = tf.getmembers()
                metadata["entry_count"] = len(members)
                entries_list = [f"{m.name} ({m.size} B)" for m in members[:50]]
                for m in members[:50]:
                    if any(m.name.lower().endswith(ext) for ext in SUSPICIOUS_EXTS):
                        findings.append(
                            Finding(
                                detection_name=f"Executable/Script Inside TAR ({m.name})",
                                description=f"TAR archive contains potentially dangerous file '{m.name}'.",
                                evidence=f"Entry: {m.name} ({m.size} bytes)",
                                file_location=f"TAR:{m.name}",
                                severity="High",
                                confidence=95,
                                detection_method="Confirmed Signature",
                                is_confirmed=True,
                                threat_category="Potential Malware Delivery",
                            )
                        )
                extracted.append(
                    ExtractedItem(
                        content="\n".join(entries_list),
                        content_type="Metadata",
                        file_location="TAR Header Listing",
                        extraction_method="TarFile Directory Listing",
                        detection_technique="Archive Structure Inspection",
                        confidence=99,
                        extraction_status="Extracted",
                    )
                )
        except Exception as exc:
            metadata["parse_error"] = str(exc)

    return findings, extracted, metadata
