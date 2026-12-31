"""
Steganography & Entropy Forensics Analyzer.
Computes Shannon entropy and checks LSB bit-plane distribution on images.
"""
import math
import struct
from typing import List, Tuple, Dict, Any
from PIL import Image
import io
from .models import Finding, ExtractedItem


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0 bits per byte)."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    entropy = 0.0
    for count in freq:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def analyze_entropy_and_stego(
    data: bytes, detected_type: str
) -> Tuple[List[Finding], List[ExtractedItem], Dict[str, Any]]:
    """Run entropy analysis and, for uncompressed/lossless images, LSB stego heuristics."""
    findings: List[Finding] = []
    extracted: List[ExtractedItem] = []
    entropy = calculate_shannon_entropy(data[:1_000_000])
    meta: Dict[str, Any] = {"shannon_entropy": entropy}

    # High entropy in plain text or BMP is unusual
    if detected_type in ("TXT", "BMP") and entropy > 7.2:
        findings.append(
            Finding(
                detection_name="Unusually High Entropy",
                description=f"Shannon entropy is {entropy}/8.0, which is abnormally high for {detected_type} and may indicate encrypted or compressed hidden data.",
                evidence=f"Entropy: {entropy} bits/byte",
                severity="Medium",
                confidence=70,
                detection_method="Entropy Analysis",
                is_confirmed=False,
                threat_category="Data Concealment",
            )
        )

    # LSB Steganography check for PNG/BMP/TIFF
    if detected_type in ("PNG", "BMP", "TIFF"):
        try:
            img = Image.open(io.BytesIO(data))
            if img.mode in ("RGB", "RGBA", "P", "L"):
                rgb_img = img.convert("RGB")
                pixels = list(rgb_img.getdata())[:100000]
                lsb_ones = 0
                total_channels = 0
                lsb_bits = []
                for px in pixels:
                    for ch in px[:3]:
                        bit = ch & 1
                        lsb_ones += bit
                        total_channels += 1
                        if len(lsb_bits) < 65536:
                            lsb_bits.append(str(bit))

                ratio = lsb_ones / max(total_channels, 1)
                meta["lsb_one_ratio"] = round(ratio, 4)

                # 1. Check for custom STEG header: b"STEG" + 4-byte big-endian length + UTF-8 payload
                raw_lsb_bytes = _bits_to_bytes("".join(lsb_bits))
                steg_extracted = False
                if raw_lsb_bytes.startswith(b"STEG") and len(raw_lsb_bytes) >= 8:
                    payload_len = struct.unpack(">I", raw_lsb_bytes[4:8])[0]
                    if 0 < payload_len <= len(raw_lsb_bytes) - 8:
                        payload_bytes = raw_lsb_bytes[8 : 8 + payload_len]
                        payload_text = payload_bytes.decode("utf-8", errors="replace")
                        steg_extracted = True
                        findings.append(
                            Finding(
                                detection_name="PNG/BMP LSB Steganography (STEG Header)",
                                description=f"Confirmed STEG magic header in RGB LSB stream ({payload_len} bytes payload).",
                                evidence=f"Header: STEG | Length: {payload_len} B | Preview: {payload_text[:80]!r}",
                                file_location="Image Pixel LSB Plane",
                                severity="Medium",
                                confidence=99,
                                detection_method="Confirmed Signature",
                                is_confirmed=True,
                                threat_category="Steganography",
                            )
                        )
                        extracted.append(
                            ExtractedItem(
                                content=payload_text,
                                raw_hex_preview=payload_bytes[:64].hex(" ").upper(),
                                content_type="Text",
                                file_location="Image Pixel LSB Plane (STEG Header)",
                                extraction_method="STEG Header RGB LSB Extraction",
                                detection_technique="STEG Magic Header + Big-Endian Length",
                                confidence=99,
                                extraction_status="Extracted",
                            )
                        )

                # 2. Fallback: Null-terminated ASCII/UTF-8 from LSBs
                lsb_str = _bits_to_ascii("".join(lsb_bits))
                printable_chars = sum(32 <= ord(c) <= 126 or c in "\n\r\t" for c in lsb_str)
                if not steg_extracted and len(lsb_str) >= 8 and (printable_chars / len(lsb_str)) > 0.80:
                    findings.append(
                        Finding(
                            detection_name="Potential LSB Steganography (Readable ASCII)",
                            description="Least Significant Bits (LSB) of image pixels contain a high ratio of printable ASCII characters.",
                            evidence=f"LSB ASCII preview: {lsb_str[:80]!r}",
                            file_location="Pixel LSB Plane",
                            severity="High",
                            confidence=80,
                            detection_method="Heuristic",
                            is_confirmed=False,
                            threat_category="Steganography",
                        )
                    )
                    extracted.append(
                        ExtractedItem(
                            content=lsb_str[:4096],
                            content_type="Text",
                            file_location="Image Pixel LSB Plane",
                            extraction_method="LSB Bit-Plane Extraction",
                            detection_technique="LSB Statistical & ASCII Check",
                            confidence=85,
                            extraction_status="Extracted" if len(lsb_str) <= 4096 else "Partial",
                        )
                    )
                elif 0.495 <= ratio <= 0.505 and total_channels >= 15000:
                    findings.append(
                        Finding(
                            detection_name="LSB Uniformity Anomaly",
                            description=f"Pixel LSB distribution is unusually uniform (ratio={ratio:.4f}), a common statistical indicator of LSB steganography.",
                            evidence=f"LSB 1-bit ratio: {ratio:.4f} across {total_channels} channels",
                            file_location="Pixel LSB Plane",
                            severity="Low",
                            confidence=55,
                            detection_method="Heuristic",
                            is_confirmed=False,
                            threat_category="Steganography",
                        )
                    )
        except Exception:
            pass

    return findings, extracted, meta


def _bits_to_bytes(bits: str) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        out.append(int(bits[i : i + 8], 2))
    return bytes(out)


def _bits_to_ascii(bits: str) -> str:
    chars = []
    for i in range(0, len(bits) - 7, 8):
        byte_val = int(bits[i : i + 8], 2)
        if byte_val == 0:
            break
        chars.append(chr(byte_val))
    return "".join(chars)
