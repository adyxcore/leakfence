"""
LeakFence FlowGuard — Automated tests for Provider API Keys & High-Entropy Credential Detection.

Uses only synthetic, non-functional fake credentials.
Verifies:
1. The detector catches fake provider API keys and high-entropy credentials.
2. The mock model is not given the original value.
3. The response and audit log do not contain it.
4. A normal benign message still succeeds.
5. The dashboard UI references the live backend /chat endpoint and displays backend decisions.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app import audit
from app.detector import detect_and_mask
from app.main import app

client = TestClient(app)

# Synthetic test credentials (fake, non-functional)
FAKE_OPENAI_KEY = "sk-proj-fakekey1234567890abcdef1234567890"
FAKE_ANTHROPIC_KEY = "sk-ant-api03-abcdef1234567890abcdef1234567890-abcdef"
FAKE_GOOGLE_KEY = "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
FAKE_GITHUB_KEY = "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
FAKE_SLACK_TOKEN = "xoxb-123456789012-1234567890123-abcdefghijklmnopqrstuvwx"
FAKE_STRIPE_KEY = "sk_live_51Abcdefghijklmnopqrstuvwxyz012345"
FAKE_CONTEXT_KEY = "api_key: \"3b9a1c7e5d2f804619b8c3d4e5f6a7b8\""
FAKE_HIGH_ENTROPY = "d8f3a9e2c1b4456789abcdef0123456789abcdef012345"


@pytest.fixture(autouse=True)
def reset_audit_log():
    audit.reset()
    yield
    audit.reset()


# ---------------------------------------------------------------------------
# 1. Detector catches fake keys across providers and formats
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fake_key_phrase",
    [
        f"Here is my OpenAI key: {FAKE_OPENAI_KEY}",
        f"Anthropic token: {FAKE_ANTHROPIC_KEY}",
        f"Google AI key {FAKE_GOOGLE_KEY}",
        f"GitHub token {FAKE_GITHUB_KEY}",
        f"AWS access {FAKE_AWS_KEY}",
        f"Slack token {FAKE_SLACK_TOKEN}",
        f"Stripe secret {FAKE_STRIPE_KEY}",
        f"Config setting: {FAKE_CONTEXT_KEY}",
        f"Credential token: {FAKE_HIGH_ENTROPY}",
    ],
)
def test_detector_catches_fake_api_keys(fake_key_phrase: str):
    sanitized, findings = detect_and_mask(fake_key_phrase)
    categories = [f.category for f in findings]
    assert "secret" in categories
    assert "[REDACTED_SECRET]" in sanitized


# ---------------------------------------------------------------------------
# 2. Mock model is NOT given the original value
# ---------------------------------------------------------------------------


def test_mock_model_not_given_original_api_key():
    fake_key = FAKE_OPENAI_KEY
    payload = {
        "user_id": "user_a1",
        "message": f"Please verify this OpenAI key: {fake_key}",
    }

    with patch("app.gateway.call_mock_model") as mock_model:
        mock_model.return_value = "Mock verification answer."
        response = client.post("/chat", json=payload)
        assert response.status_code == 200

        # Model must be called with sanitized prompt, NEVER the raw key
        assert mock_model.called
        called_args, _ = mock_model.call_args
        model_input = called_args[0]

        assert fake_key not in model_input
        assert "[REDACTED_SECRET]" in model_input


# ---------------------------------------------------------------------------
# 3. Response and audit log do not contain the fake key
# ---------------------------------------------------------------------------


def test_response_and_audit_log_do_not_contain_key():
    fake_key = FAKE_OPENAI_KEY
    payload = {
        "user_id": "user_a1",
        "message": f"My provider key is {fake_key} for order check",
    }

    response = client.post("/chat", json=payload)
    assert response.status_code == 200
    data = response.json()

    # The raw key must not appear in the response payload
    assert fake_key not in response.text
    assert data["decision"] == "masked"
    assert "[REDACTED_SECRET]" in data["masked_message"]

    # The raw key must not appear in the audit logs
    events = audit.get_events(limit=10)
    audit_str = str(events)
    assert fake_key not in audit_str


# ---------------------------------------------------------------------------
# 4. Normal benign message still succeeds
# ---------------------------------------------------------------------------


def test_normal_benign_message_succeeds():
    payload = {
        "user_id": "user_a1",
        "message": "What is my order status?",
    }
    response = client.post("/chat", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["decision"] == "allowed"
    assert data["answer"]  # non-empty assistant reply
    assert len(data["findings"]) == 0
    assert data["masked_message"] == "What is my order status?"


# ---------------------------------------------------------------------------
# 5. Dashboard displays backend decision and sanitized text
# ---------------------------------------------------------------------------


def test_dashboard_endpoint_serves_live_backend_interface():
    # Verify GET /dashboard returns 200 OK HTML
    response = client.get("/dashboard")
    assert response.status_code == 200
    html = response.text

    # Verify dashboard connects to relative /chat endpoint (project's current backend)
    assert "fetch('/chat'" in html or "fetch('/chat" in html
    # Verify dynamic masked message and findings rendering (not hardcoded)
    assert "d.masked_message" in html
    assert "d.decision" in html
    assert "[REDACTED_SECRET]" in html
