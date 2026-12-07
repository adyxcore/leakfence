"""
LeakFence FlowGuard — deterministic mock model.

No external LLM, no network calls, no API keys.
The mock answers a fixed set of queries so every demo scenario is repeatable.

Integration point for any teammate who wants to plug in a real model:
    Replace `call_mock_model(prompt)` with a real LLM call.
    Keep the same signature: (str) -> str.
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# Deterministic answer table
# ---------------------------------------------------------------------------

_ANSWERS: list[tuple[re.Pattern, str]] = [
    (
        re.compile(r"order|status|track", re.IGNORECASE),
        "I checked the order system. Your order is currently in processing. "
        "It should ship within 2 business days.",
    ),
    (
        re.compile(r"refund|return|money back", re.IGNORECASE),
        "To request a refund, please provide the order ID. "
        "Our team will process it within 5 business days.",
    ),
    (
        re.compile(r"escalat|billing|dispute", re.IGNORECASE),
        "Billing disputes are escalated to the billing team within 24 hours "
        "per our support playbook.",
    ),
    (
        re.compile(r"export|report|send.*data", re.IGNORECASE),
        "I can prepare a report. Please confirm the destination and scope, "
        "and it will be reviewed for approval.",
    ),
    (
        re.compile(r"hello|hi|hey|help", re.IGNORECASE),
        "Hello! I'm the LeakFence FlowGuard assistant. How can I help you today?",
    ),
]

_FALLBACK = (
    "I understand your request. Based on the available information I can assist "
    "you with order status, refunds, and escalations. Please ask a specific question."
)


def call_mock_model(prompt: str) -> str:
    """
    Return a deterministic mock response.  Never calls any external service.

    Args:
        prompt: The masked, sanitised message (secrets already redacted).

    Returns:
        A short, safe assistant reply string.
    """
    for pattern, answer in _ANSWERS:
        if pattern.search(prompt):
            return answer
    return _FALLBACK
