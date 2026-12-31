"""
File Comparison & Difference Analysis Module.
Read-only comparison of Original vs Modified files.
"""
import hashlib
from typing import Dict, Any, List
from .signature_analyzer import detect_file_signature, analyze_signatures_and_appended
from .image_analyzer import analyze_image
from .pdf_analyzer import analyze_pdf


def compare_files(
    orig_bytes: bytes,
    orig_name: str,
    mod_bytes: bytes,
    mod_name: str,
) -> Dict[str, Any]:
    """Perform read-only binary, signature, and metadata comparison between two files."""
    orig_hash = hashlib.sha256(orig_bytes).hexdigest()
    mod_hash = hashlib.sha256(mod_bytes).hexdigest()
    hash_match = orig_hash == mod_hash

    orig_sig = detect_file_signature(orig_bytes, orig_name)
    mod_sig = detect_file_signature(mod_bytes, mod_name)

    formats_differ = orig_sig["detected_type"] != mod_sig["detected_type"]
    limitation_note = (
        f"File formats differ ({orig_sig['detected_type']} vs {mod_sig['detected_type']}). "
        "Comparison is limited to binary-level analysis."
        if formats_differ
        else None
    )

    # Binary diff regions (chunked byte-by-byte comparison up to min length)
    min_len = min(len(orig_bytes), len(mod_bytes))
    max_len = max(len(orig_bytes), len(mod_bytes))
    modified_regions: List[Dict[str, Any]] = []
    added_data: List[Dict[str, Any]] = []
    removed_data: List[Dict[str, Any]] = []

    i = 0
    while i < min_len and len(modified_regions) < 100:
        if orig_bytes[i] != mod_bytes[i]:
            start = i
            while i < min_len and orig_bytes[i] != mod_bytes[i] and (i - start) < 256:
                i += 1
            modified_regions.append(
                {
                    "type": "Modified",
                    "start_offset": start,
                    "end_offset": i,
                    "offset_hex": f"0x{start:08X}",
                    "length": i - start,
                    "original_hex": orig_bytes[start:i][:32].hex(" ").upper(),
                    "modified_hex": mod_bytes[start:i][:32].hex(" ").upper(),
                }
            )
        else:
            i += 1

    if len(mod_bytes) > len(orig_bytes):
        added_len = len(mod_bytes) - len(orig_bytes)
        added_slice = mod_bytes[len(orig_bytes) :]
        added_data.append(
            {
                "type": "Added",
                "start_offset": len(orig_bytes),
                "end_offset": len(mod_bytes),
                "offset_hex": f"0x{len(orig_bytes):08X}",
                "length": added_len,
                "hex_preview": added_slice[:64].hex(" ").upper(),
                "ascii_preview": added_slice[:128].decode("utf-8", errors="replace"),
            }
        )
    elif len(orig_bytes) > len(mod_bytes):
        rem_len = len(orig_bytes) - len(mod_bytes)
        rem_slice = orig_bytes[len(mod_bytes) :]
        removed_data.append(
            {
                "type": "Removed",
                "start_offset": len(mod_bytes),
                "end_offset": len(orig_bytes),
                "offset_hex": f"0x{len(mod_bytes):08X}",
                "length": rem_len,
                "hex_preview": rem_slice[:64].hex(" ").upper(),
                "ascii_preview": rem_slice[:128].decode("utf-8", errors="replace"),
            }
        )

    # Metadata comparison if same format
    metadata_diffs: List[Dict[str, Any]] = []
    if not formats_differ:
        orig_meta, mod_meta = {}, {}
        if orig_sig["detected_type"] in ("PNG", "JPG", "GIF", "BMP", "TIFF", "WEBP"):
            _, _, orig_meta = analyze_image(orig_bytes)
            _, _, mod_meta = analyze_image(mod_bytes)
        elif orig_sig["detected_type"] == "PDF":
            _, _, orig_meta = analyze_pdf(orig_bytes)
            _, _, mod_meta = analyze_pdf(mod_bytes)

        all_keys = set(orig_meta.keys()) | set(mod_meta.keys())
        for k in sorted(all_keys):
            v1 = str(orig_meta.get(k, "—"))[:200]
            v2 = str(mod_meta.get(k, "—"))[:200]
            if v1 != v2:
                metadata_diffs.append({"field": k, "original": v1, "modified": v2})

    # Newly detected suspicious indicators in modified file
    orig_findings, _ = analyze_signatures_and_appended(orig_bytes, orig_name, orig_sig)
    mod_findings, _ = analyze_signatures_and_appended(mod_bytes, mod_name, mod_sig)
    orig_names = {f.detection_name for f in orig_findings}
    new_indicators = [
        {"detection_name": f.detection_name, "severity": f.severity, "evidence": f.evidence}
        for f in mod_findings
        if f.detection_name not in orig_names
    ]

    summary = (
        "Files are byte-for-byte identical."
        if hash_match
        else f"Files differ: {len(modified_regions)} modified region(s), "
        f"{len(added_data)} added block(s), {len(removed_data)} removed block(s), "
        f"{len(new_indicators)} newly detected indicator(s)."
    )

    return {
        "original": {
            "file_name": orig_name,
            "file_size": len(orig_bytes),
            "sha256": orig_hash,
            "detected_type": orig_sig["detected_type"],
            "signature": orig_sig["signature_description"],
        },
        "modified": {
            "file_name": mod_name,
            "file_size": len(mod_bytes),
            "sha256": mod_hash,
            "detected_type": mod_sig["detected_type"],
            "signature": mod_sig["signature_description"],
        },
        "hash_match": hash_match,
        "size_delta": len(mod_bytes) - len(orig_bytes),
        "formats_differ": formats_differ,
        "limitation_note": limitation_note,
        "modified_regions": modified_regions,
        "added_data": added_data,
        "removed_data": removed_data,
        "metadata_differences": metadata_diffs,
        "new_suspicious_indicators": new_indicators,
        "summary": summary,
    }
