"""
Risk Classification, AI-Powered Plain-English Explanation, and MITRE ATT&CK Threat Mapping Engine.
"""
from typing import List, Tuple
from .models import Finding, AIExplanation, MitreMapping

SEVERITY_WEIGHTS = {
    "Critical": 40,
    "High": 25,
    "Medium": 12,
    "Low": 5,
    "Informational": 1,
}

MITRE_KNOWLEDGE_BASE = {
    "Steganography": {
        "technique_id": "T1027.003",
        "technique_name": "Obfuscated Files or Information: Steganography",
        "tactic": "Defense Evasion",
        "relationship": "Least Significant Bit (LSB) or pixel-plane anomalies indicate potential use of steganography to conceal payloads or data inside benign-looking media.",
        "recommendations": [
            "Inspect extracted LSB data in an isolated sandbox.",
            "Compare against the original unedited media file if available.",
            "Strip metadata and re-encode untrusted images before redistribution."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1027/003/",
    },
    "Data Concealment": {
        "technique_id": "T1027",
        "technique_name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "relationship": "Appended data after EOF, encrypted archive entries, or embedded OLE objects are commonly used to hide secondary payloads from standard scanners.",
        "recommendations": [
            "Carve and inspect the appended or embedded byte region in a hex viewer.",
            "Verify the file hash against threat intelligence feeds.",
            "Block or quarantine files with unexpected trailing payloads."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1027/",
    },
    "File Format Manipulation": {
        "technique_id": "T1036.008",
        "technique_name": "Masquerading: Masquerade File Type",
        "tactic": "Defense Evasion",
        "relationship": "A mismatch between the file extension and its actual magic-byte signature suggests file type masquerading to bypass extension-based filters.",
        "recommendations": [
            "Enforce MIME and magic-byte validation at email and web gateways.",
            "Do not open the file using its claimed extension.",
            "Investigate the source of the renamed file."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1036/008/",
    },
    "Polyglot File Indicators": {
        "technique_id": "T1027.009",
        "technique_name": "Obfuscated Files or Information: Embedded Payloads",
        "tactic": "Defense Evasion",
        "relationship": "Multiple valid file signatures within a single file indicate a polyglot or container-embedded payload designed to evade signature-based detection.",
        "recommendations": [
            "Extract the secondary signature region and analyze it independently.",
            "Restrict execution of dual-format files in endpoint policies."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1027/009/",
    },
    "Suspicious Embedded Script": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "relationship": "Embedded JavaScript in PDFs or script tags/commands inside binary files can be used to execute unauthorized code upon opening.",
        "recommendations": [
            "Disable JavaScript execution in PDF readers.",
            "Never execute extracted script snippets on production hosts.",
            "Review script strings in a static text/hex viewer."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1059/",
    },
    "Potential Malware Delivery": {
        "technique_id": "T1566.001",
        "technique_name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "relationship": "VBA macros, PDF Launch/OpenAction triggers, or executables inside archives are primary mechanisms for delivering malware via attachments.",
        "recommendations": [
            "Block macro-enabled documents and executable archive attachments at the mail gateway.",
            "Detonate suspicious attachments only in an isolated, offline sandbox.",
            "Alert SOC/IR teams if the file was received by end users."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1566/001/",
    },
    "Phishing-Related Content": {
        "technique_id": "T1566.002",
        "technique_name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "relationship": "External URI links or external OOXML relationships can redirect users to credential-harvesting pages or fetch remote malicious templates.",
        "recommendations": [
            "Inspect extracted URLs against URL reputation services.",
            "Block external template fetching in Office applications."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1566/002/",
    },
    "Data Exfiltration Indicators": {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "relationship": "Embedded URLs or network indicators inside non-text binaries may represent command-and-control or exfiltration endpoints.",
        "recommendations": [
            "Check extracted URLs/domains in firewall and DNS logs.",
            "Monitor outbound connections from hosts that handled this file."
        ],
        "mitre_url": "https://attack.mitre.org/techniques/T1041/",
    },
}


def evaluate_risk(findings: List[Finding]) -> Tuple[str, int]:
    """Compute overall risk level and 0-100 score from findings."""
    if not findings:
        return "Informational", 0

    score = 0
    severities = {f.severity for f in findings}
    for f in findings:
        weight = SEVERITY_WEIGHTS.get(f.severity, 1)
        score += int(weight * (f.confidence / 100.0))

    score = min(100, score)

    if "Critical" in severities or score >= 75:
        return "Critical", max(score, 75)
    if "High" in severities or score >= 45:
        return "High", max(score, 45)
    if "Medium" in severities or score >= 20:
        return "Medium", max(score, 20)
    if "Low" in severities or score >= 5:
        return "Low", max(score, 5)
    return "Informational", score


def generate_ai_explanations(findings: List[Finding]) -> List[AIExplanation]:
    """Generate structured, plain-English forensic explanations for each finding."""
    explanations: List[AIExplanation] = []
    for f in findings:
        status_label = "Confirmed Finding" if f.is_confirmed else "Heuristic Suspicion"
        is_harmless_note = (
            "Potentially benign/informational, though worth reviewing."
            if f.severity in ("Informational", "Low")
            else "Suspicious — warrants careful forensic review before trusting the file."
        )
        explanations.append(
            AIExplanation(
                finding_id=f.finding_id,
                detection_name=f.detection_name,
                what_detected=f"{status_label}: {f.description}",
                content_type=f.threat_category,
                why_embedded=(
                    "Creators or attackers may embed this data to store metadata, attach resources, "
                    "or conceal secondary payloads outside normal file boundaries."
                ),
                possible_purpose=f"Associated with {f.threat_category.lower()} ({f.detection_method}).",
                suspicious_or_harmless=is_harmless_note,
                associated_threat=f.threat_category,
                supporting_evidence=f.evidence,
                next_steps=(
                    "Inspect the exact byte offset in the Interactive Hex Viewer, verify the SHA-256 hash, "
                    "and do not execute or open the file in an untrusted environment."
                ),
                is_confirmed=f.is_confirmed,
            )
        )
    return explanations


def map_mitre_attack(findings: List[Finding]) -> List[MitreMapping]:
    """Map detected findings to relevant MITRE ATT&CK techniques."""
    mappings: List[MitreMapping] = []
    seen_techs = set()

    for f in findings:
        if f.severity == "Informational" and f.threat_category == "Suspicious Metadata":
            continue
        kb = MITRE_KNOWLEDGE_BASE.get(f.threat_category)
        if not kb:
            continue
        tid = kb["technique_id"]
        if tid in seen_techs:
            continue
        seen_techs.add(tid)
        mappings.append(
            MitreMapping(
                technique_id=tid,
                technique_name=kb["technique_name"],
                tactic=kb["tactic"],
                relationship=kb["relationship"],
                supporting_evidence=f"{f.detection_name}: {f.evidence[:120]}",
                confidence=f.confidence,
                detection_method=f.detection_method,
                recommendations=kb["recommendations"],
                mitre_url=kb["mitre_url"],
            )
        )
    return mappings
