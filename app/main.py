"""
LeakFence FlowGuard — FastAPI application entry point.

Endpoints:
  GET  /health        — liveness check
  POST /chat          — main security-gated AI chat endpoint
  GET  /audit         — recent privacy-safe audit events
  GET  /metrics       — aggregated counters (integration point for Arpit)
  POST /demo/reset    — clear audit log for a fresh demo run
"""

from __future__ import annotations

from typing import Any

import json
from pathlib import Path

from fastapi import FastAPI, File, Form, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse

from app import audit
from app.gateway import handle_chat, handle_upload_and_chat
from app.schemas import ChatRequest, ChatResponse

STATIC_INDEX = Path(__file__).parent / "static" / "index.html"

app = FastAPI(
    title="LeakFence FlowGuard",
    description=(
        "Hackathon prototype — synthetic-data-only AI security gateway. "
        "Controls identity, policy, tool authorisation, and audit logging."
    ),
    version="0.1.0",
)

# Allow the dashboard (Krishna's module) to call from any local origin during dev.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],     # tighten to specific origin before any real deployment
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["*"],
)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


@app.get("/", tags=["ops"])
def root() -> dict[str, str]:
    """Root status endpoint returning 200 OK for frontend health probes."""
    return {"status": "ok", "service": "LeakFence FlowGuard", "docs": "/docs"}


@app.get("/dashboard", tags=["ui"])
@app.get("/ui", tags=["ui"])
def dashboard():
    """Interactive visual dashboard for demonstrations."""
    if STATIC_INDEX.exists():
        return FileResponse(STATIC_INDEX)
    return RedirectResponse(url="/docs")


@app.get("/health", tags=["ops"])
@app.get("/status", tags=["ops"])
@app.get("/ping", tags=["ops"])
def health() -> dict[str, str]:
    """Liveness check. Returns 200 when the server is running."""
    return {"status": "ok", "service": "LeakFence FlowGuard"}



# ---------------------------------------------------------------------------
# Chat — main pipeline
# ---------------------------------------------------------------------------


@app.post("/chat", response_model=ChatResponse, tags=["gateway"])
def chat(request: ChatRequest) -> ChatResponse:
    """
    Run the 10-step LeakFence security pipeline and return a structured response.

    The backend resolves tenant and permissions from **user_id** only.
    Do NOT send tenant_id, role, or permission fields — they will be ignored.
    """
    return handle_chat(request)


@app.post("/upload-and-chat", response_model=ChatResponse, tags=["gateway"])
async def upload_and_chat(
    file: UploadFile = File(..., description="Document file (.pdf or .xlsx)"),
    user_id: str = Form(..., description="Backend-registered user identifier"),
    message: str = Form(default="", description="Optional query or prompt"),
    tool_proposal: str | None = Form(default=None, description="Optional tool proposal JSON"),
) -> ChatResponse:
    """
    Inspect and scan uploaded PDF and XLSX documents for payment card data,
    secrets, PII, and prompt injections before AI model invocation.
    """
    parsed_tool = None
    if tool_proposal:
        try:
            parsed_tool = json.loads(tool_proposal)
        except Exception:
            parsed_tool = None

    file_bytes = await file.read()
    return handle_upload_and_chat(
        user_id=user_id,
        file_bytes=file_bytes,
        filename=file.filename or "uploaded_document",
        content_type=file.content_type,
        message=message,
        tool_proposal=parsed_tool,
    )


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------


@app.get("/audit", tags=["ops"])
def get_audit(
    limit: int = Query(default=50, ge=1, le=200, description="Max events to return"),
    tenant_id: str | None = Query(default=None, description="Filter by tenant"),
) -> list[dict[str, Any]]:
    """
    Return recent privacy-safe audit events (most recent first).

    No raw secrets, full prompts, or full document text are stored.
    """
    return audit.get_events(limit=limit, tenant_id=tenant_id)


# ---------------------------------------------------------------------------
# Metrics  (integration point for Arpit)
# ---------------------------------------------------------------------------


@app.get("/metrics", tags=["ops"])
def get_metrics() -> dict[str, Any]:
    """
    Return aggregated counters derived from the audit log.

    Integration point for Arpit:
        Extend `app.audit.get_metrics()` with richer counters or
        wire this endpoint to your benchmarking framework.
    """
    return audit.get_metrics()


# ---------------------------------------------------------------------------
# Demo reset
# ---------------------------------------------------------------------------


@app.post("/demo/reset", tags=["ops"])
def demo_reset() -> dict[str, str]:
    """
    Clear the in-memory audit log for a repeatable demo.

    WARNING: This is a demo-only endpoint. Remove before any real deployment.
    """
    audit.reset()
    return {"status": "reset", "message": "Audit log cleared for demo."}
