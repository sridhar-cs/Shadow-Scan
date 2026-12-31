"""
Image Forensics Analyzer.
Inspects EXIF, GPS, PNG tEXt/zTXt/iTXt chunks, JPEG comments, and image structure.
"""
import io
from typing import List, Tuple, Dict, Any
from PIL import Image, ExifTags
from .models import Finding, ExtractedItem


def analyze_image(data: bytes) -> Tuple[List[Finding], List[ExtractedItem], Dict[str, Any]]:
    """Inspect image metadata, EXIF, GPS, and embedded text chunks."""
    findings: List[Finding] = []
    extracted: List[ExtractedItem] = []
    metadata: Dict[str, Any] = {}

    try:
        img = Image.open(io.BytesIO(data))
        metadata["format"] = img.format
        metadata["mode"] = img.mode
        metadata["dimensions"] = f"{img.width}x{img.height}"

        # Inspect PNG/GIF/WEBP info dictionary (comments, description, software, custom chunks)
        info_dict = {}
        standard_keys = {"dpi", "gamma", "chromaticity", "srgb", "aspect", "loop", "duration", "background", "transparency"}
        for k, v in (img.info or {}).items():
            if k in ("icc_profile", "exif"):
                continue
            val_str = str(v)[:1000]
            info_dict[str(k)] = val_str
            if str(k).lower() not in standard_keys and len(val_str.strip()) > 0:
                findings.append(
                    Finding(
                        detection_name=f"Embedded Image Text Chunk ({k})",
                        description=f"Image contains textual metadata in '{k}' chunk.",
                        evidence=f"{k}: {val_str[:150]}",
                        file_location=f"Image Metadata ({k})",
                        severity="Informational" if len(val_str) < 100 else "Low",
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
                        file_location=f"Image Info Chunk '{k}'",
                        extraction_method="Pillow Image Info Parser",
                        detection_technique="Metadata Inspection",
                        confidence=95,
                        extraction_status="Extracted",
                    )
                )

        if info_dict:
            metadata["info_chunks"] = info_dict

        # EXIF Inspection
        exif_raw = img.getexif()
        if exif_raw:
            exif_parsed: Dict[str, str] = {}
            has_gps = False
            for tag_id, value in exif_raw.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                val_str = str(value)[:300]
                exif_parsed[tag_name] = val_str
                if tag_name == "GPSInfo":
                    has_gps = True
                if tag_name in ("UserComment", "ImageDescription", "XPComment", "Copyright") and val_str.strip():
                    findings.append(
                        Finding(
                            detection_name=f"EXIF {tag_name} Metadata",
                            description=f"EXIF field '{tag_name}' contains embedded text.",
                            evidence=f"{tag_name}: {val_str[:150]}",
                            file_location=f"EXIF:{tag_name}",
                            severity="Informational",
                            confidence=95,
                            detection_method="Metadata Inspection",
                            is_confirmed=True,
                            threat_category="Suspicious Metadata",
                        )
                    )
                    extracted.append(
                        ExtractedItem(
                            content=val_str,
                            content_type="Metadata",
                            file_location=f"EXIF:{tag_name}",
                            extraction_method="EXIF Tag Parser",
                            detection_technique="Metadata Inspection",
                            confidence=95,
                            extraction_status="Extracted",
                        )
                    )

            if has_gps:
                findings.append(
                    Finding(
                        detection_name="GPS Location Metadata Present",
                        description="Image contains EXIF GPSInfo coordinates, which can reveal physical location.",
                        evidence="EXIF GPSInfo tag present",
                        file_location="EXIF:GPSInfo",
                        severity="Low",
                        confidence=99,
                        detection_method="Metadata Inspection",
                        is_confirmed=True,
                        threat_category="Suspicious Metadata",
                    )
                )
            metadata["exif"] = exif_parsed

    except Exception as exc:
        metadata["parse_error"] = str(exc)

    return findings, extracted, metadata
