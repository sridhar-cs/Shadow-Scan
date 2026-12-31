"""
Audio Forensics Analyzer (MP3, WAV, FLAC, OGG).
Uses mutagen to inspect ID3 tags, comments, embedded artwork, and metadata.
"""
import io
from typing import List, Tuple, Dict, Any
from mutagen import File as MutagenFile
from .models import Finding, ExtractedItem


def analyze_audio(data: bytes, filename: str) -> Tuple[List[Finding], List[ExtractedItem], Dict[str, Any]]:
    """Inspect audio metadata, ID3 tags, comments, and embedded artwork."""
    findings: List[Finding] = []
    extracted: List[ExtractedItem] = []
    metadata: Dict[str, Any] = {}

    try:
        audio = MutagenFile(io.BytesIO(data))
        if audio is None:
            metadata["note"] = "Mutagen could not parse audio container."
            return findings, extracted, metadata

        if hasattr(audio, "info") and audio.info:
            metadata["length_seconds"] = round(getattr(audio.info, "length", 0), 2)
            metadata["bitrate"] = getattr(audio.info, "bitrate", None)
            metadata["sample_rate"] = getattr(audio.info, "sample_rate", None)

        tags_summary: Dict[str, str] = {}
        if audio.tags:
            for k, v in audio.tags.items():
                key_str = str(k)
                if key_str.startswith("APIC"):
                    findings.append(
                        Finding(
                            detection_name="Embedded Cover Artwork (APIC)",
                            description="Audio file contains embedded image artwork in ID3 APIC frame.",
                            evidence=f"Tag: {key_str}",
                            file_location=f"ID3:{key_str}",
                            severity="Informational",
                            confidence=95,
                            detection_method="Metadata Inspection",
                            is_confirmed=True,
                            threat_category="Suspicious Metadata",
                        )
                    )
                else:
                    val_str = str(v)[:300]
                    tags_summary[key_str] = val_str
                    if any(term in key_str.lower() for term in ("comm", "comment", "desc", "txxx", "user")):
                        findings.append(
                            Finding(
                                detection_name=f"Audio Comment/Custom Tag ({key_str})",
                                description=f"Audio file contains comment or custom text tag '{key_str}'.",
                                evidence=val_str[:150],
                                file_location=f"AudioTag:{key_str}",
                                severity="Informational" if len(val_str) < 120 else "Low",
                                confidence=90,
                                detection_method="Metadata Inspection",
                                is_confirmed=True,
                                threat_category="Suspicious Metadata",
                            )
                        )
                        extracted.append(
                            ExtractedItem(
                                content=val_str,
                                content_type="Metadata",
                                file_location=f"AudioTag:{key_str}",
                                extraction_method="Mutagen Tag Parser",
                                detection_technique="Metadata Inspection",
                                confidence=90,
                                extraction_status="Extracted",
                            )
                        )
        metadata["tags"] = tags_summary
    except Exception as exc:
        metadata["parse_error"] = str(exc)

    return findings, extracted, metadata
