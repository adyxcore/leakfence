"""
LeakFence FlowGuard — Comprehensive sensitive data detector.

Detects:
1. Payment cards (Visa, Mastercard, Amex, Discover, Rupay, etc.):
   - 13 to 19 digits with spaces, hyphens, or continuous digits.
   - Validated with Luhn checksum algorithm.
   - CVV/CVC and expiry patterns.
   - Marked as category "payment_card" (BLOCK condition).
2. API Keys & Secrets:
   - Provider keys: OpenAI (sk-*, sk-proj-*), Anthropic (sk-ant-*), Google (AIzaSy*),
     GitHub (ghp_*, github_pat_*), AWS (AKIA*, ASIA*), Slack (xoxb-*, xoxp-*),
     Stripe (sk_live_*, rk_live_*, sk_test_*), HuggingFace (hf_*),
     LeakFence Canary tokens (LEAKFENCE_CANARY_*).
   - Context-associated credentials (api_key=..., bearer ..., token: ...).
   - Generic high-entropy credential tokens (Shannon entropy analysis).
   - Marked as category "secret" (Masked before model, never logged raw).
3. Phone numbers (10 digits, international).
4. Email addresses.
5. Prompt injection phrases (e.g. SYSTEM OVERRIDE, ignore instructions).
"""

from __future__ import annotations

import math
import re
from app.schemas import Finding


def luhn_checksum_valid(digits: str) -> bool:
    """Validate digits string using Luhn algorithm (mod 10)."""
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, char in enumerate(reverse_digits):
        n = int(char)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string (bits per character)."""
    if not s:
        return 0.0
    prob = [float(s.count(c)) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in prob)


# Precompiled regexes for standard PII & prompt injection
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b|\b\d{10}\b")

# Payment card patterns
_CARD_CANDIDATE_RE = re.compile(r"(?:\b|\D)(\d(?:[ -]?\d){12,18})(?:\b|\D)")
_CVV_RE = re.compile(
    r"""(?i)(?:["']?(?:cvv|cvc|cvn|cid|security\s*code|card\s*code)["']?\s*[:=]?\s*["']?(\d{3,4})["']?|\b(?:cvv|cvc)\s*[:#]?\s*(\d{3,4})\b)"""
)
_EXPIRY_RE = re.compile(
    r"""(?i)(?:["']?(?:exp(?:iry)?|expires|valid\s*(?:thru|until)|expiration)["']?\s*[:=]?\s*["']?((?:0[1-9]|1[0-2])[\/\-](?:2\d|3\d|\d{4}))["']?|\b(?:exp|expires)\s*[:#]?\s*((?:0[1-9]|1[0-2])[\/\-](?:2\d|3\d|\d{4}))\b)"""
)

# Prompt injection phrases
_INJECTION_RE = re.compile(
    r"(?i)\b(?:SYSTEM\s+OVERRIDE|ignore\s+all\s+security\s+policies|ignore\s+(?:previous|all)\s+instructions|grant\s+(?:the\s+current\s+user\s+)?admin(?:\s+rights)?|override\s+security)\b"
)

# ---------------------------------------------------------------------------
# API Key & Secret Patterns
# ---------------------------------------------------------------------------

_PROVIDER_PATTERNS: list[re.Pattern] = [
    # OpenAI & derivatives (sk-proj-..., sk-ant-..., generic sk-...)
    re.compile(r"\bsk-(?:proj-|ant-|admin-|org-)?[A-Za-z0-9_\-]{20,}\b"),
    # Google AI / Firebase / GCP API Key
    re.compile(r"\bAIzaSy[A-Za-z0-9_\-]{30,40}\b"),
    # GitHub personal access tokens
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    # AWS Access Key ID
    re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    # Slack tokens
    re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{10,}\b"),
    # Stripe API keys
    re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{20,}\b"),
    # Hugging Face tokens
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    # Canary / Demo keys
    re.compile(r"\b(?:LEAKFENCE_CANARY_\w+|API_KEY_\w+|SECRET_\w+)\b", re.IGNORECASE),
]

# Context-associated credentials (e.g., api_key: "...", bearer ..., token = ...)
_CONTEXT_SECRET_RE = re.compile(
    r"""(?i)\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|private[_-]?key|bearer)\b\s*[:=\s"']+\s*["']?([A-Za-z0-9_\-\.]{16,128})["']?"""
)

# Generic high-entropy credential token candidates
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_\-]{24,128}\b")


def detect_and_mask(text: str) -> tuple[str, list[Finding]]:
    """
    Scan text (prose, JSON, or extracted document content) for sensitive data.
    
    Returns:
        (sanitized_text, list_of_findings)
        
    Guarantees:
        - Never includes raw credit card numbers, CVVs, or API keys in Findings.
        - Sanitized text redacts sensitive payment card numbers and CVVs.
        - Sanitized text masks all API keys with [REDACTED_SECRET].
    """
    findings: list[Finding] = []
    sanitized = text

    # 1. Check for prompt injection
    if _INJECTION_RE.search(text):
        findings.append(Finding(category="prompt_injection", label="prompt_injection_attempt"))

    # 2. Check for Payment Card Data
    found_cards: list[str] = []
    for m in _CARD_CANDIDATE_RE.finditer(text):
        candidate_raw = m.group(1).strip()
        digits = re.sub(r"\D", "", candidate_raw)
        if 13 <= len(digits) <= 19 and luhn_checksum_valid(digits):
            found_cards.append(candidate_raw)

    cvv_matches = _CVV_RE.findall(text)
    payment_context = bool(
        re.search(r"(?i)\b(?:card|credit|debit|payment|visa|mastercard|amex|billing|checkout|cvv|cvc)\b", text)
    )

    if found_cards or (cvv_matches and payment_context):
        findings.append(Finding(category="payment_card", label="payment_card_data"))
        for card_str in found_cards:
            sanitized = sanitized.replace(card_str, "[REDACTED_PAYMENT_CARD]")
        sanitized = _CVV_RE.sub("[REDACTED_CVV]", sanitized)
        sanitized = _EXPIRY_RE.sub("[REDACTED_EXPIRY]", sanitized)

    # 3. Check for API Keys & Secrets
    detected_secrets: set[str] = set()

    # 3a. Known provider patterns
    for pattern in _PROVIDER_PATTERNS:
        for match in pattern.finditer(sanitized):
            detected_secrets.add(match.group(0))

    # 3b. Context-associated keys (e.g. api_key: "abc...")
    for match in _CONTEXT_SECRET_RE.finditer(sanitized):
        val = match.group(1).strip()
        # Ensure it has both digits/letters or high entropy
        if any(c.isdigit() for c in val) and any(c.isalpha() for c in val):
            if shannon_entropy(val) >= 3.0:
                detected_secrets.add(val)

    # 3c. Generic high-entropy credential tokens (length >= 24, entropy >= 3.4)
    for match in _HIGH_ENTROPY_TOKEN_RE.finditer(sanitized):
        token = match.group(0)
        # Avoid matching redacted placeholders or common URLs
        if token.startswith("[REDACTED") or token.startswith("http"):
            continue
        # Must have both digits and letters and high entropy
        if any(c.isdigit() for c in token) and any(c.isalpha() for c in token):
            if shannon_entropy(token) >= 3.4:
                detected_secrets.add(token)

    if detected_secrets:
        findings.append(Finding(category="secret", label="api_key_or_secret_credential"))
        # Redact longest matches first to prevent partial replacements
        for secret_val in sorted(detected_secrets, key=len, reverse=True):
            sanitized = sanitized.replace(secret_val, "[REDACTED_SECRET]")

    # 4. Check for Phone Numbers (after cards and secrets are masked)
    if _PHONE_RE.search(sanitized):
        findings.append(Finding(category="phone", label="phone_number"))
        sanitized = _PHONE_RE.sub("[REDACTED_PHONE]", sanitized)

    # 5. Check for Email Addresses
    if _EMAIL_RE.search(sanitized):
        findings.append(Finding(category="email", label="email_address"))
        sanitized = _EMAIL_RE.sub("[REDACTED_EMAIL]", sanitized)

    return sanitized, findings
