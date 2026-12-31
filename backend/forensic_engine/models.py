"""
Standardized data models for SHADOWSCAN forensic findings and analysis results.
"""
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
import uuid


class Finding(BaseModel):
    finding_id: str = Field(default_factory=lambda: f"FND-{uuid.uuid4().hex[:8].upper()}")
    detection_name: str
    description: str
    evidence: str
    byte_offset: Optional[int] = None
    byte_end: Optional[int] = None
    file_location: Optional[str] = None
    severity: str = "Informational"  # Critical, High, Medium, Low, Informational
    confidence: int = 50  # 0-100
    detection_method: str = "Heuristic"  # Confirmed Signature, Structural Analysis, Heuristic, Entropy Analysis, Metadata Inspection
    is_confirmed: bool = False
    threat_category: str = "Unknown Embedded Content"


class ExtractedItem(BaseModel):
    item_id: str = Field(default_factory=lambda: f"EXT-{uuid.uuid4().hex[:8].upper()}")
    content: str  # Text or hex preview
    raw_hex_preview: Optional[str] = None
    base64_decoded: Optional[str] = None
    content_type: str  # e.g., "Text", "Binary", "Metadata", "Script", "Embedded File"
    file_location: Optional[str] = None
    byte_offset: Optional[int] = None
    byte_end: Optional[int] = None
    extraction_method: str
    detection_technique: str
    confidence: int = 75
    extraction_status: str = "Extracted"  # Extracted, Partial, Truncated


class AIExplanation(BaseModel):
    finding_id: str
    detection_name: str
    what_detected: str
    content_type: str
    why_embedded: str
    possible_purpose: str
    suspicious_or_harmless: str
    associated_threat: str
    supporting_evidence: str
    next_steps: str
    is_confirmed: bool


class MitreMapping(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    relationship: str
    supporting_evidence: str
    confidence: int
    detection_method: str
    recommendations: List[str]
    mitre_url: str


class TechniqueResult(BaseModel):
    technique: str
    compatibility: str  # Supported, Not Applicable, Unavailable
    detection: str  # Detected, Suspected, Not Detected, Skipped
    extraction: str  # Success, Partial, Failed, N/A
    evidence: str = ""


class AnalysisResult(BaseModel):
    analysis_id: str
    file_name: str
    file_type: str
    detected_extension: str
    mime_type: str
    file_size: int
    sha256_hash: str
    file_signature: str
    signature_match: bool
    analysis_date: str
    overall_risk: str  # Critical, High, Medium, Low, Informational
    risk_score: int  # 0-100
    hidden_content_status: str
    metadata_status: str
    embedded_object_status: str
    analysis_completeness: str
    findings: List[Finding] = []
    extracted_content: List[ExtractedItem] = []
    ai_explanations: List[AIExplanation] = []
    mitre_mappings: List[MitreMapping] = []
    technique_results: List[TechniqueResult] = []
    metadata_summary: Dict[str, Any] = {}
    unavailable_checks: List[str] = []
    status: str = "Completed"
