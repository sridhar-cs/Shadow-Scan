"""
Content Classifier for safely recovered hidden payloads.
Never executes recovered content.
"""
import json
import re


def classify_recovered_content(text: str) -> str:
    """Classify recovered text into a human-readable language or payload type."""
    if not text or not text.strip():
        return "Empty / Binary"

    stripped = text.strip()

    # JSON
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            json.loads(stripped)
            return "JSON"
        except Exception:
            pass

    # HTML / Script
    if re.search(r"(?i)<(!doctype|html|script|body|div|iframe)\b", stripped):
        return "HTML / Embedded Script"

    # Python source code
    if re.search(r"\b(def\s+\w+\s*\(|import\s+\w+|from\s+\w+\s+import|print\s*\()", stripped):
        return "Python Source Code"

    # JavaScript
    if re.search(r"\b(function\s+\w*\s*\(|const\s+\w+\s*=|let\s+\w+\s*=|console\.log\s*\()", stripped):
        return "JavaScript"

    # SQL
    if re.search(r"(?i)\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DROP\s+TABLE)\b", stripped):
        return "SQL"

    # Shell script
    if stripped.startswith("#!/bin/") or re.search(r"\b(powershell|Invoke-Expression|curl\s+-|wget\s+)\b", stripped, re.I):
        return "Shell Script"

    # Base64
    if re.fullmatch(r"[A-Za-z0-9+/=\r\n]{24,}", stripped):
        return "Base64 Encoded"

    return "Plain Text"
