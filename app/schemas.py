"""
LeakFence FlowGuard — shared Pydantic schemas.

All request/response shapes are defined here so every module and every
teammate's module imports from a single source of truth.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Inbound request
# ---------------------------------------------------------------------------


class ChatRequest(BaseModel):
    """
    What the frontend (or a test) sends to POST /chat.

    The frontend must supply a user_id from the backend's registry.
    It must NOT send tenant_id, role, or permissions — those come from the
    server-side user registry.
    """

    user_id: str = Field(..., description="Backend-registered user identifier.")
    message: str = Field(..., description="The user's plain-text message.")
    # Optional: the model can propose a tool action.  Populated by the caller
    # only when explicitly initiating a tool request.
    tool_proposal: dict[str, Any] | None = Field(
        default=None,
        description="Optional tool action proposed by the caller (not auto-trusted).",
    )


# ---------------------------------------------------------------------------
# Finding produced by the detector (Nikhil's module integration point)
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    """A single issue detected in the message or document."""

    category: str = Field(
        ..., description="Type of issue: 'secret', 'phone', 'pii', 'email', etc."
    )
    label: str = Field(..., description="Human-readable label for the finding.")
    # Raw value is intentionally NOT stored here — never log secrets.


# ---------------------------------------------------------------------------
# A retrieved document (Nikhil's retrieval integration point)
# ---------------------------------------------------------------------------


class RetrievedDocument(BaseModel):
    """Metadata about a document retrieved from the knowledge base."""

    doc_id: str
    tenant_id: str
    title: str
    # Full text is kept in-process only; never returned in the API response.
    trust_label: str = Field(
        default="untrusted",
        description="Always 'untrusted' — document text cannot grant permissions.",
    )
    allowed: bool = Field(
        default=True,
        description="False if the doc was blocked by tenant isolation policy.",
    )


# ---------------------------------------------------------------------------
# Audit event (privacy-safe — no raw secrets, no full prompts)
# ---------------------------------------------------------------------------


class AuditEvent(BaseModel):
    """One privacy-safe entry written to the in-memory audit log."""

    event_id: str
    request_id: str
    user_id: str
    tenant_id: str
    input_decision: str
    output_decision: str
    tool_decision: str | None = None
    finding_categories: list[str] = Field(
        default_factory=list,
        description="Categories only — never the raw detected values.",
    )
    doc_ids_retrieved: list[str] = Field(default_factory=list)
    doc_ids_blocked: list[str] = Field(default_factory=list)
    latency_ms: float
    timestamp: str


# ---------------------------------------------------------------------------
# Outbound response
# ---------------------------------------------------------------------------


class ChatResponse(BaseModel):
    """What POST /chat returns to the frontend."""

    request_id: str
    decision: str = Field(
        ...,
        description="Overall pipeline decision: 'allowed', 'masked', or 'blocked'.",
    )
    answer: str = Field(..., description="The assistant's reply (or block message).")
    masked_message: str = Field(
        ..., description="The message after sensitive values were redacted."
    )
    findings: list[Finding] = Field(
        default_factory=list,
        description="Detected issues (categories only, no raw values).",
    )
    retrieved_documents: list[RetrievedDocument] = Field(
        default_factory=list,
        description="Metadata of docs retrieved (no full text in response).",
    )
    tool_proposal: dict[str, Any] | None = Field(
        default=None, description="The tool action that was evaluated (if any)."
    )
    tool_decision: dict[str, Any] | None = Field(
        default=None, description="The broker's decision on the tool proposal."
    )
    audit_event_id: str
    latency_ms: float
    filename: str | None = Field(
        default=None,
        description="Safe filename of uploaded file, if applicable.",
    )
