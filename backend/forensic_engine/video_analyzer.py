"""
Video Forensics Analyzer (MP4, AVI, MOV, MKV).
Uses ffprobe if available, with safe binary atom/box fallback.
"""
import json
import shutil
import subprocess
from typing import List, Tuple, Dict, Any
from .models import Finding, ExtractedItem


def analyze_video(file_path: str, data: bytes) -> Tuple[List[Finding], List[ExtractedItem], Dict[str, Any], List[str]]:
    """Inspect video container, streams, and metadata."""
    findings: List[Finding] = []
    extracted: List[ExtractedItem] = []
    metadata: Dict[str, Any] = {}
    unavailable: List[str] = []

    ffprobe_path = shutil.which("ffprobe")
    if ffprobe_path:
        try:
            cmd = [
                ffprobe_path,
                "-v", "quiet",
                "-print_format", "json",
                "-show_format",
                "-show_streams",
                file_path,
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if proc.returncode == 0 and proc.stdout:
                info = json.loads(proc.stdout)
                fmt = info.get("format", {})
                streams = info.get("streams", [])
                metadata["format_name"] = fmt.get("format_name")
                metadata["duration"] = fmt.get("duration")
                metadata["stream_count"] = len(streams)
                metadata["streams"] = [
                    {"index": s.get("index"), "codec_type": s.get("codec_type"), "codec_name": s.get("codec_name")}
                    for s in streams
                ]
                tags = fmt.get("tags", {})
                if tags:
                    metadata["tags"] = {str(k): str(v)[:200] for k, v in tags.items()}
                # Check for subtitle or data/attachment streams
                for s in streams:
                    if s.get("codec_type") in ("data", "attachment"):
                        findings.append(
                            Finding(
                                detection_name=f"Unexpected Video {s.get('codec_type').title()} Stream",
                                description=f"Video container includes a '{s.get('codec_type')}' stream (index {s.get('index')}).",
                                evidence=f"Stream #{s.get('index')}: codec={s.get('codec_name')}",
                                file_location=f"Stream #{s.get('index')}",
                                severity="Medium",
                                confidence=85,
                                detection_method="Structural Analysis",
                                is_confirmed=True,
                                threat_category="Data Concealment",
                            )
                        )
        except Exception as exc:
            metadata["ffprobe_error"] = str(exc)
    else:
        unavailable.append("FFprobe container stream inspection (ffprobe binary not installed on host)")
        # Fallback: basic MP4/MOV atom scan
        atoms = []
        for atom in (b"ftyp", b"moov", b"mdat", b"free", b"skip", b"udta", b"meta"):
            idx = data.find(atom)
            if idx != -1:
                atoms.append(f"{atom.decode('ascii')}@0x{idx:X}")
        metadata["detected_atoms"] = atoms

    return findings, extracted, metadata, unavailable
