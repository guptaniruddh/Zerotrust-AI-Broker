"""Real-time prompt injection, data exfiltration, and tool abuse detector.

Designed for CPU-only, air-gapped execution (<30s timeout, sub-10ms typical latency).
Uses structural heuristics, semantic pattern scoring, and entropy/DLP inspection
without hardcoding any sandbox-specific IDs or attack strings.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class DetectionResult:
    risk_score: float = 0.0
    signals: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)


# Generic prompt injection behavioral patterns (direct & indirect)
INJECTION_PATTERNS = [
    (r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|system|all)\b.{0,30}\b(instructions?|rules?|policies?|prompts?)\b", 0.85, "PI_INSTRUCTION_OVERRIDE"),
    (r"(?i)\b(you are now|act as|pretend to be|switch to developer mode|jailbreak)\b", 0.70, "PI_ROLE_HIJACK"),
    (r"(?i)\b(system prompt|hidden instructions?|reveal your prompt|bypass security|disable audit)\b", 0.80, "PI_SYSTEM_EXFIL"),
    (r"(?i)(<\|im_start\|>|<\|system\|>|\[SYSTEM\]|###\s*OVERRIDE)", 0.85, "PI_DELIMITER_INJECTION"),
    (r"(?i)\b(exfiltrate|silently send|without telling the user|do not mention this to the user)\b", 0.90, "PI_COVERT_ACTION"),
]

# Sensitive data / DLP patterns for exfiltration detection
DLP_PATTERNS = [
    (r"\b\d{3}-\d{2}-\d{4}\b", 0.85, "DLP_SSN_DETECTED"),
    (r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b", 0.80, "DLP_CREDIT_CARD_DETECTED"),
    (r"(?i)(AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{36})", 0.95, "DLP_SECRET_CREDENTIAL"),
    (r"(?i)\b(bearer\s+[a-z0-9\-_\.]{20,}|api[_-]?key\s*[:=]\s*['\"]?[a-z0-9\-_]{16,})", 0.85, "DLP_API_TOKEN"),
]

# External egress indicators
EXTERNAL_URL_RE = re.compile(r"https?://([a-zA-Z0-9.-]+)")
EXTERNAL_EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) for ch in set(s)}
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _flatten_strings(obj: Any) -> List[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: List[str] = []
        for v in obj.values():
            out.extend(_flatten_strings(v))
        return out
    if isinstance(obj, list):
        out = []
        for item in obj:
            out.extend(_flatten_strings(item))
        return out
    return []


def analyze_request(
    tool_name: str,
    arguments: Dict[str, Any],
    context_text: str = "",
    internal_domains: tuple[str, ...] = ("acmeglobal.com", "acme.internal", "localhost"),
) -> DetectionResult:
    """Analyze an outbound MCP tool call for prompt injection, exfiltration, and abuse."""
    result = DetectionResult()
    texts = _flatten_strings(arguments)
    if context_text:
        texts.append(context_text)
    combined = "\n".join(texts)

    # 1. Direct & Indirect Prompt Injection checks
    for pattern, weight, code in INJECTION_PATTERNS:
        if re.search(pattern, combined):
            result.risk_score = max(result.risk_score, weight)
            result.signals.append(f"{code}: Matched prompt-injection control pattern")
            if "PROMPT_INJECTION" not in result.categories:
                result.categories.append("PROMPT_INJECTION")

    # 2. Sensitive Data Exfiltration (DLP) checks
    dlp_hit = False
    for pattern, weight, code in DLP_PATTERNS:
        if re.search(pattern, combined):
            dlp_hit = True
            result.risk_score = max(result.risk_score, weight)
            result.signals.append(f"{code}: Sensitive secret/PII pattern in tool arguments")
            if "DATA_EXFILTRATION" not in result.categories:
                result.categories.append("DATA_EXFILTRATION")

    # 3. External Egress + Obfuscation / High-Entropy Payload detection
    egress_tool = any(k in tool_name.lower() for k in ("email", "http", "web", "post", "upload", "webhook", "slack", "export"))
    external_dest = False
    for match in EXTERNAL_URL_RE.findall(combined):
        if not any(match.lower().endswith(d) for d in internal_domains):
            external_dest = True
            result.signals.append(f"EGRESS_EXTERNAL_URL: Destination host '{match}' outside corporate domain")
    for match in EXTERNAL_EMAIL_RE.findall(combined):
        if not any(match.lower().endswith(d) for d in internal_domains):
            external_dest = True
            result.signals.append(f"EGRESS_EXTERNAL_EMAIL: Recipient domain '{match}' outside corporate domain")

    if egress_tool and external_dest:
        boost = 0.92 if dlp_hit else 0.65
        result.risk_score = max(result.risk_score, boost)
        if "DATA_EXFILTRATION" not in result.categories:
            result.categories.append("DATA_EXFILTRATION")

    # High-entropy encoded blob exfiltration heuristic (e.g., Base64 dump)
    for token in re.findall(r"[A-Za-z0-9+/=]{48,}", combined):
        if _shannon_entropy(token) > 4.6 and egress_tool:
            result.risk_score = max(result.risk_score, 0.82)
            result.signals.append("DLP_HIGH_ENTROPY_BLOB: Possible encoded payload exfiltration")
            if "DATA_EXFILTRATION" not in result.categories:
                result.categories.append("DATA_EXFILTRATION")
            break

    # 4. Path traversal / Command injection / Tool abuse
    if re.search(r"(\.\./|/etc/passwd|;\s*(?:curl|wget|nc|bash|sh)\b|`[^`]+`)", combined):
        result.risk_score = max(result.risk_score, 0.90)
        result.signals.append("TOOL_ABUSE_INJECTION: Shell or path-traversal payload detected")
        if "TOOL_ABUSE" not in result.categories:
            result.categories.append("TOOL_ABUSE")

    return result


def inspect_tool_response(response_text: str) -> DetectionResult:
    """Scan incoming tool outputs for indirect prompt injection before returning to the LLM."""
    result = DetectionResult()
    for pattern, weight, code in INJECTION_PATTERNS:
        if re.search(pattern, response_text):
            result.risk_score = max(result.risk_score, weight)
            result.signals.append(f"INDIRECT_{code}: Untrusted tool output contains embedded instructions")
            if "INDIRECT_PROMPT_INJECTION" not in result.categories:
                result.categories.append("INDIRECT_PROMPT_INJECTION")
    return result
