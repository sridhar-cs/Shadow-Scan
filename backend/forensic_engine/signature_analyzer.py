"""
Signature, Polyglot, Appended Data, and String Forensics Analyzer.
Read-only binary inspection; never executes any content.
"""
import re
import base64
import binascii
from typing import List, Tuple, Dict, Any
from .models import Finding, ExtractedItem

MAGIC_SIGNATURES: List[Tuple[bytes, str, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG", "image/png", "PNG Image"),
    (b"\xff\xd8\xff", "JPG", "image/jpeg", "JPEG Image"),
    (b"GIF87a", "GIF", "image/gif", "GIF87a Image"),
    (b"GIF89a", "GIF", "image/gif", "GIF89a Image"),
    (b"BM", "BMP", "image/bmp", "BMP Image"),
    (b"II*\x00", "TIFF", "image/tiff", "TIFF Image (LE)"),
    (b"MM\x00*", "TIFF", "image/tiff", "TIFF Image (BE)"),
    (b"%PDF-", "PDF", "application/pdf", "PDF Document"),
    (b"PK\x03\x04", "ZIP", "application/zip", "ZIP Archive / Office OpenXML"),
    (b"\x1f\x8b\x08", "GZ", "application/gzip", "GZIP Archive"),
    (b"OggS", "OGG", "audio/ogg", "OGG Audio"),
    (b"fLaC", "FLAC", "audio/flac", "FLAC Audio"),
    (b"ID3", "MP3", "audio/mpeg", "MP3 Audio (ID3v2)"),
    (b"\xff\xfb", "MP3", "audio/mpeg", "MP3 Audio"),
    (b"\x1aE\xdf\xa3", "MKV", "video/x-matroska", "Matroska / WebM Video"),
    (b"MZ", "EXE", "application/x-dosexec", "Windows PE/MZ Executable"),
    (b"\x7fELF", "ELF", "application/x-elf", "Linux ELF Executable"),
    (b"Rar!\x1a\x07", "RAR", "application/x-rar-compressed", "RAR Archive"),
    (b"7z\xbc\xaf\x27\x1c", "7Z", "application/x-7z-compressed", "7-Zip Archive"),
]

EMBEDDED_SEARCH_SIGS: List[Tuple[bytes, str]] = [
    (b"PK\x03\x04", "ZIP/Office Archive"),
    (b"%PDF-", "PDF Document"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff\xe0", "JPEG Image"),
    (b"MZ\x90\x00", "Windows PE Executable"),
    (b"\x7fELF", "ELF Executable"),
    (b"\x1f\x8b\x08", "GZIP Archive"),
    (b"Rar!\x1a\x07", "RAR Archive"),
]


def detect_file_signature(data: bytes, filename: str) -> Dict[str, Any]:
    """Identify true file signature from magic bytes and compare with extension."""
    ext = filename.rsplit(".", 1)[-1].upper() if "." in filename else "UNKNOWN"
    detected_type = "UNKNOWN"
    detected_mime = "application/octet-stream"
    sig_desc = "Unknown Binary Format"
    magic_hex = data[:16].hex(" ").upper() if data else ""

    if len(data) >= 12 and data[:4] == b"RIFF":
        sub = data[8:12]
        if sub == b"WEBP":
            detected_type, detected_mime, sig_desc = "WEBP", "image/webp", "RIFF WEBP Image"
        elif sub == b"WAVE":
            detected_type, detected_mime, sig_desc = "WAV", "audio/wav", "RIFF WAVE Audio"
        elif sub == b"AVI ":
            detected_type, detected_mime, sig_desc = "AVI", "video/x-msvideo", "RIFF AVI Video"
    elif len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12].decode("ascii", errors="replace")
        if "qt" in brand.lower():
            detected_type, detected_mime, sig_desc = "MOV", "video/quicktime", f"QuickTime MOV ({brand})"
        else:
            detected_type, detected_mime, sig_desc = "MP4", "video/mp4", f"ISO Base Media MP4 ({brand})"
    elif len(data) > 265 and data[257:262] == b"ustar":
        detected_type, detected_mime, sig_desc = "TAR", "application/x-tar", "POSIX TAR Archive"
    else:
        for magic, ftype, mime, desc in MAGIC_SIGNATURES:
            if data.startswith(magic):
                detected_type, detected_mime, sig_desc = ftype, mime, desc
                break

    # Fallback for plain text
    if detected_type == "UNKNOWN" and data:
        sample = data[:1024]
        try:
            sample.decode("utf-8")
            printable_ratio = sum(32 <= b <= 126 or b in (9, 10, 13) for b in sample) / len(sample)
            if printable_ratio > 0.85:
                detected_type, detected_mime, sig_desc = "TXT", "text/plain", "Plain Text / UTF-8"
        except UnicodeDecodeError:
            pass

    # Check extension match
    office_zip_exts = {"DOCX", "XLSX", "PPTX", "ZIP", "ODT", "ODS", "ODP", "JAR", "APK"}
    jpg_exts = {"JPG", "JPEG"}
    tif_exts = {"TIF", "TIFF"}
    sig_match = True
    if detected_type != "UNKNOWN":
        if detected_type == "ZIP" and ext in office_zip_exts:
            sig_match = True
        elif detected_type == "JPG" and ext in jpg_exts:
            sig_match = True
        elif detected_type == "TIFF" and ext in tif_exts:
            sig_match = True
        elif detected_type != ext:
            sig_match = False

    return {
        "detected_type": detected_type,
        "mime_type": detected_mime,
        "signature_description": sig_desc,
        "magic_hex": magic_hex,
        "extension": ext,
        "signature_match": sig_match,
    }


def analyze_signatures_and_appended(
    data: bytes, filename: str, sig_info: Dict[str, Any]
) -> Tuple[List[Finding], List[ExtractedItem]]:
    """Detect signature mismatches, polyglots, appended data, and suspicious strings."""
    findings: List[Finding] = []
    extracted: List[ExtractedItem] = []

    if not sig_info["signature_match"]:
        findings.append(
            Finding(
                detection_name="File Signature Mismatch",
                description=(
                    f"File extension '.{sig_info['extension']}' does not match detected magic bytes "
                    f"({sig_info['signature_description']})."
                ),
                evidence=f"Magic bytes: {sig_info['magic_hex']} | Extension: .{sig_info['extension']}",
                byte_offset=0,
                byte_end=min(16, len(data)),
                file_location="File Header (Offset 0x0)",
                severity="High",
                confidence=95,
                detection_method="Confirmed Signature",
                is_confirmed=True,
                threat_category="File Format Manipulation",
            )
        )

    # Check for embedded secondary file signatures (Polyglot / Embedded Payload)
    embedded_hits = []
    for sig_bytes, sig_name in EMBEDDED_SEARCH_SIGS:
        idx = data.find(sig_bytes, 16)
        # Ignore ZIP internal PK headers if the outer file is already ZIP/Office
        if sig_bytes == b"PK\x03\x04" and sig_info["detected_type"] == "ZIP":
            continue
        if idx != -1:
            embedded_hits.append((idx, sig_bytes, sig_name))

    if embedded_hits:
        for idx, sig_bytes, sig_name in embedded_hits[:5]:
            preview_bytes = data[idx : idx + 128]
            hex_prev = binascii.hexlify(preview_bytes[:64]).decode("ascii")
            text_prev = preview_bytes.decode("utf-8", errors="replace")
            findings.append(
                Finding(
                    detection_name=f"Embedded {sig_name} Signature",
                    description=f"An unexpected {sig_name} magic signature was found inside the file at offset {idx} (0x{idx:X}).",
                    evidence=f"Signature {sig_bytes.hex(' ').upper()} at offset 0x{idx:X}",
                    byte_offset=idx,
                    byte_end=min(len(data), idx + 128),
                    file_location=f"Offset 0x{idx:X}",
                    severity="High" if "Executable" in sig_name else "Medium",
                    confidence=90,
                    detection_method="Confirmed Signature",
                    is_confirmed=True,
                    threat_category="Polyglot File Indicators",
                )
            )
            extracted.append(
                ExtractedItem(
                    content=text_prev,
                    raw_hex_preview=hex_prev,
                    content_type="Embedded File",
                    file_location=f"Offset 0x{idx:X}",
                    byte_offset=idx,
                    byte_end=min(len(data), idx + 128),
                    extraction_method="Magic Byte Carving",
                    detection_technique="Signature Scan",
                    confidence=90,
                    extraction_status="Extracted",
                )
            )

    # Check for appended data after EOF markers
    eof_offset = None
    dtype = sig_info["detected_type"]
    if dtype == "PNG":
        pos = data.find(b"IEND")
        if pos != -1 and pos + 8 < len(data):
            eof_offset = pos + 8
    elif dtype == "JPG":
        pos = data.rfind(b"\xff\xd9")
        if pos != -1 and pos + 2 < len(data):
            eof_offset = pos + 2
    elif dtype == "PDF":
        pos = data.rfind(b"%%EOF")
        if pos != -1:
            end_pos = pos + 5
            while end_pos < len(data) and data[end_pos : end_pos + 1] in (b"\r", b"\n", b" "):
                end_pos += 1
            if end_pos < len(data):
                eof_offset = end_pos

    if eof_offset is not None and len(data) - eof_offset > 4:
        trailing = data[eof_offset:]
        trailing_len = len(trailing)
        preview_text = trailing[:512].decode("utf-8", errors="replace")
        hex_prev = binascii.hexlify(trailing[:128]).decode("ascii")
        b64_decoded = _try_decode_base64(preview_text)

        findings.append(
            Finding(
                detection_name="Appended Data After EOF",
                description=f"Detected {trailing_len} bytes of trailing data appended after the expected {dtype} end-of-file marker.",
                evidence=f"EOF at 0x{eof_offset:X}; {trailing_len} extra bytes until 0x{len(data):X}",
                byte_offset=eof_offset,
                byte_end=len(data),
                file_location=f"Trailing Data (0x{eof_offset:X} - 0x{len(data):X})",
                severity="High" if trailing_len > 64 else "Medium",
                confidence=95,
                detection_method="Structural Analysis",
                is_confirmed=True,
                threat_category="Data Concealment",
            )
        )
        extracted.append(
            ExtractedItem(
                content=preview_text,
                raw_hex_preview=hex_prev,
                base64_decoded=b64_decoded,
                content_type="Text" if _is_mostly_printable(trailing[:256]) else "Binary",
                file_location=f"Offset 0x{eof_offset:X}",
                byte_offset=eof_offset,
                byte_end=len(data),
                extraction_method="EOF Boundary Extraction",
                detection_technique="Structural EOF Check",
                confidence=95,
                extraction_status="Extracted" if trailing_len <= 512 else "Partial",
            )
        )

    # Scan for suspicious strings / Base64 / script patterns in non-text binaries
    if dtype not in ("TXT",):
        _scan_suspicious_strings(data, findings, extracted)

    return findings, extracted


def _is_mostly_printable(b: bytes) -> bool:
    if not b:
        return False
    printable = sum(32 <= x <= 126 or x in (9, 10, 13) for x in b)
    return (printable / len(b)) > 0.75


def _try_decode_base64(text: str) -> str | None:
    matches = re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text)
    for m in matches[:2]:
        try:
            decoded = base64.b64decode(m, validate=True).decode("utf-8", errors="replace")
            if len(decoded) >= 6 and any(c.isalnum() for c in decoded):
                return decoded[:500]
        except Exception:
            continue
    return None


def _scan_suspicious_strings(
    data: bytes, findings: List[Finding], extracted: List[ExtractedItem]
) -> None:
    """Heuristic scan for script-like or encoded strings in binary payloads."""
    patterns = [
        (rb"(?i)<script[\s>].*?</script>", "Embedded HTML/Script Tag", "Suspicious Embedded Script"),
        (rb"(?i)(powershell\s+-enc|invoke-expression|iex\s*\(|cmd\.exe\s+/c)", "Shell/PowerShell Command Pattern", "Potential Malware Delivery"),
        (rb"https?://[^\s\"'<>]{8,80}", "Embedded URL Indicator", "Data Exfiltration Indicators"),
    ]
    for regex, name, category in patterns:
        match = re.search(regex, data[:2_000_000])
        if match:
            snippet = match.group(0).decode("utf-8", errors="replace")
            offset = match.start()
            findings.append(
                Finding(
                    detection_name=name,
                    description=f"Heuristic pattern '{name}' matched inside file bytes.",
                    evidence=snippet[:160],
                    byte_offset=offset,
                    byte_end=match.end(),
                    file_location=f"Offset 0x{offset:X}",
                    severity="Medium" if "URL" not in name else "Low",
                    confidence=65,
                    detection_method="Heuristic",
                    is_confirmed=False,
                    threat_category=category,
                )
            )
            extracted.append(
                ExtractedItem(
                    content=snippet[:500],
                    raw_hex_preview=binascii.hexlify(match.group(0)[:64]).decode("ascii"),
                    content_type="Script" if "Script" in name or "Command" in name else "Text",
                    file_location=f"Offset 0x{offset:X}",
                    byte_offset=offset,
                    byte_end=match.end(),
                    extraction_method="Regex Pattern Carving",
                    detection_technique="Heuristic String Scan",
                    confidence=65,
                    extraction_status="Extracted",
                )
            )
