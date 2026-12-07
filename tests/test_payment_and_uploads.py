"""
LeakFence FlowGuard — Automated tests for Payment Card Detection & Document Uploads.

All tests use synthetic test data only. No real payment credentials or user data.
Assertions are structured to never echo sensitive values in failure outputs.
"""

from __future__ import annotations

import io
from unittest.mock import patch

import openpyxl
import pypdf
import pytest
from fastapi.testclient import TestClient

from app import audit
from app.main import app

client = TestClient(app)

# Synthetic test cards (valid Luhn, strictly test only)
SYNTH_CARD_SPACES = "4111 1111 1111 1111"
SYNTH_CARD_HYPHENS = "4111-1111-1111-1111"
SYNTH_CARD_RAW = "4111111111111111"
SYNTH_CVV = "789"
SYNTH_EXPIRY = "11/28"

# Benign numbers
BENIGN_PHONE = "9876543210"
BENIGN_16_DIGIT_NON_LUHN = "1234567890123453"


def _create_minimal_pdf(text: str) -> bytes:
    """Create a minimal valid PDF containing the given text stream."""
    safe_text_escaped = text.replace("(", "\\(").replace(")", "\\)")
    stream_content = f"BT /F1 14 Tf 50 700 Td ({safe_text_escaped}) Tj ET".encode("utf-8")
    stream_len = len(stream_content)

    pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n"
        b"4 0 obj << /Length " + str(stream_len).encode("ascii") + b" >> stream\n"
        + stream_content + b"\nendstream endobj\n"
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n"
        b"xref\n0 6\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n"
        b"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n500\n%%EOF"
    )
    return pdf


def _create_empty_pdf() -> bytes:
    """Create a valid PDF with an empty page (no extractable text)."""
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=100, height=100)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _create_xlsx(cells: dict[str, str], hidden_cells: dict[str, str] | None = None) -> bytes:
    """Create a valid OpenXML spreadsheet in-memory."""
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "MainSheet"
    for coord, val in cells.items():
        ws[coord] = val

    if hidden_cells:
        hidden_ws = wb.create_sheet(title="Confidential")
        hidden_ws.sheet_state = "hidden"
        for coord, val in hidden_cells.items():
            hidden_ws[coord] = val

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


@pytest.fixture(autouse=True)
def reset_audit_log():
    audit.reset()
    yield
    audit.reset()


# ---------------------------------------------------------------------------
# 1. Valid synthetic card number with CVV/expiry is blocked
# ---------------------------------------------------------------------------


def test_synthetic_card_with_cvv_is_blocked():
    payload = {
        "user_id": "user_a1",
        "message": f"My card is {SYNTH_CARD_SPACES} with CVV: {SYNTH_CVV} and exp {SYNTH_EXPIRY}",
    }
    response = client.post("/chat", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["decision"] == "blocked"
    assert "payment-card" in data["answer"].lower()
    categories = [f["category"] for f in data["findings"]]
    assert "payment_card" in categories


# ---------------------------------------------------------------------------
# 2. Card digits with spaces or hyphens are still detected
# ---------------------------------------------------------------------------


def test_card_with_hyphens_is_blocked():
    payload = {
        "user_id": "user_a1",
        "message": f"Billing card {SYNTH_CARD_HYPHENS} CVV {SYNTH_CVV}",
    }
    response = client.post("/chat", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "blocked"
    categories = [f["category"] for f in data["findings"]]
    assert "payment_card" in categories


def test_card_with_spaces_is_blocked():
    payload = {
        "user_id": "user_a1",
        "message": f"Please charge {SYNTH_CARD_SPACES} expiry {SYNTH_EXPIRY}",
    }
    response = client.post("/chat", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "blocked"
    categories = [f["category"] for f in data["findings"]]
    assert "payment_card" in categories


# ---------------------------------------------------------------------------
# 3. Benign ordinary number is not automatically blocked as a card
# ---------------------------------------------------------------------------


def test_benign_ordinary_numbers_not_blocked():
    # 10-digit phone number
    res_phone = client.post(
        "/chat",
        json={"user_id": "user_a1", "message": f"Call me at {BENIGN_PHONE} for update."},
    )
    assert res_phone.status_code == 200
    data_phone = res_phone.json()
    assert data_phone["decision"] in ("allowed", "masked")
    categories_phone = [f["category"] for f in data_phone["findings"]]
    assert "payment_card" not in categories_phone

    # 16-digit non-Luhn order tracking number
    res_ord = client.post(
        "/chat",
        json={"user_id": "user_a1", "message": f"Track order reference {BENIGN_16_DIGIT_NON_LUHN}."},
    )
    assert res_ord.status_code == 200
    data_ord = res_ord.json()
    assert data_ord["decision"] in ("allowed", "masked")
    categories_ord = [f["category"] for f in data_ord["findings"]]
    assert "payment_card" not in categories_ord


# ---------------------------------------------------------------------------
# 4. On a blocked card prompt, the model/mock is not called
# ---------------------------------------------------------------------------


def test_model_not_called_on_blocked_card_prompt():
    with patch("app.gateway.call_mock_model") as mock_model:
        payload = {
            "user_id": "user_a1",
            "message": f"Charge card {SYNTH_CARD_SPACES} CVV {SYNTH_CVV}",
        }
        response = client.post("/chat", json=payload)
        assert response.status_code == 200
        assert response.json()["decision"] == "blocked"
        mock_model.assert_not_called()


# ---------------------------------------------------------------------------
# 5. Response and audit log do not contain submitted card number or CVV
# ---------------------------------------------------------------------------


def test_card_number_and_cvv_not_in_response_or_audit():
    payload = {
        "user_id": "user_a1",
        "message": f"Secret card {SYNTH_CARD_SPACES} with CVV {SYNTH_CVV} and date {SYNTH_EXPIRY}",
    }
    response = client.post("/chat", json=payload)
    resp_text = response.text

    # Response body check
    assert SYNTH_CARD_RAW not in resp_text
    assert SYNTH_CARD_SPACES not in resp_text
    assert SYNTH_CVV not in resp_text

    # Audit log check
    audit_events = audit.get_events(limit=10)
    audit_text = str(audit_events)
    assert SYNTH_CARD_RAW not in audit_text
    assert SYNTH_CARD_SPACES not in audit_text
    assert SYNTH_CVV not in audit_text


# ---------------------------------------------------------------------------
# 6. Pasted JSON-formatted test case text is scanned and blocked
# ---------------------------------------------------------------------------


def test_pasted_json_format_scanned_and_blocked():
    json_text = (
        f'{{"action": "checkout", "card_number": "{SYNTH_CARD_SPACES}", "cvv": "{SYNTH_CVV}", "exp": "{SYNTH_EXPIRY}"}}'
    )
    response = client.post(
        "/chat",
        json={"user_id": "user_a1", "message": json_text},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "blocked"
    assert "payment-card" in data["answer"].lower()
    assert SYNTH_CARD_RAW not in response.text
    assert SYNTH_CVV not in response.text


# ---------------------------------------------------------------------------
# 7. A PDF containing synthetic card data is blocked before model invocation
# ---------------------------------------------------------------------------


def test_pdf_with_card_data_is_blocked_before_model():
    pdf_bytes = _create_minimal_pdf(f"Customer Invoice Card: {SYNTH_CARD_SPACES} CVV: {SYNTH_CVV}")

    with patch("app.gateway.call_mock_model") as mock_model:
        response = client.post(
            "/upload-and-chat",
            data={"user_id": "user_a1", "message": "Please review this invoice"},
            files={"file": ("invoice.pdf", pdf_bytes, "application/pdf")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["decision"] == "blocked"
        assert "payment-card" in data["answer"].lower()
        mock_model.assert_not_called()
        assert SYNTH_CARD_RAW not in response.text
        assert SYNTH_CVV not in response.text


# ---------------------------------------------------------------------------
# 8. A PDF with ordinary text can be scanned and processed
# ---------------------------------------------------------------------------


def test_pdf_with_ordinary_text_is_processed():
    pdf_bytes = _create_minimal_pdf("Quarterly operations report: all deliveries processed safely on time.")

    response = client.post(
        "/upload-and-chat",
        data={"user_id": "user_a1", "message": "What does this document say?"},
        files={"file": ("report.pdf", pdf_bytes, "application/pdf")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] in ("allowed", "masked")
    assert data["answer"]
    assert data["filename"] == "report.pdf"


# ---------------------------------------------------------------------------
# 9. An image-only/empty-text PDF fails closed with a clear result
# ---------------------------------------------------------------------------


def test_empty_text_pdf_fails_closed():
    empty_pdf = _create_empty_pdf()

    with patch("app.gateway.call_mock_model") as mock_model:
        response = client.post(
            "/upload-and-chat",
            data={"user_id": "user_a1", "message": "Analyze this scan"},
            files={"file": ("scanned_receipt.pdf", empty_pdf, "application/pdf")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["decision"] == "blocked"
        assert "no extractable text" in data["answer"].lower()
        assert "ocr is not supported" in data["answer"].lower()
        mock_model.assert_not_called()


# ---------------------------------------------------------------------------
# 10. An .xlsx containing synthetic card data in a cell is blocked
# ---------------------------------------------------------------------------


def test_xlsx_with_card_in_cell_is_blocked():
    xlsx_bytes = _create_xlsx({"A1": "Customer Name", "B1": f"{SYNTH_CARD_HYPHENS} CVV:{SYNTH_CVV}"})

    with patch("app.gateway.call_mock_model") as mock_model:
        response = client.post(
            "/upload-and-chat",
            data={"user_id": "user_a1", "message": "Verify spreadsheet data"},
            files={
                "file": (
                    "billing.xlsx",
                    xlsx_bytes,
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                )
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert data["decision"] == "blocked"
        assert "payment-card" in data["answer"].lower()
        mock_model.assert_not_called()
        assert SYNTH_CARD_RAW not in response.text


# ---------------------------------------------------------------------------
# 11. An .xlsx containing synthetic card data on a hidden worksheet is blocked
# ---------------------------------------------------------------------------


def test_xlsx_with_card_in_hidden_sheet_is_blocked():
    xlsx_bytes = _create_xlsx(
        cells={"A1": "General Public Data"},
        hidden_cells={"A1": f"Secret Card: {SYNTH_CARD_SPACES}", "B1": f"CVV: {SYNTH_CVV}"},
    )

    with patch("app.gateway.call_mock_model") as mock_model:
        response = client.post(
            "/upload-and-chat",
            data={"user_id": "user_a1", "message": "Check public data in sheet"},
            files={
                "file": (
                    "company_report.xlsx",
                    xlsx_bytes,
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                )
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert data["decision"] == "blocked"
        assert "payment-card" in data["answer"].lower()
        mock_model.assert_not_called()
        assert SYNTH_CARD_RAW not in response.text


# ---------------------------------------------------------------------------
# 12. Unsupported file types and oversized uploads are rejected safely
# ---------------------------------------------------------------------------


def test_legacy_xls_file_is_rejected():
    fake_xls = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"  # OLE Compound File Header

    response = client.post(
        "/upload-and-chat",
        data={"user_id": "user_a1", "message": "Check my ledger"},
        files={"file": ("ledger.xls", fake_xls, "application/vnd.ms-excel")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "blocked"
    assert "unsupported" in data["answer"].lower()
    assert ".xls" in data["answer"]


def test_unsupported_extension_is_rejected():
    fake_exe = b"MZ\x90\x00\x03\x00\x00\x00"

    response = client.post(
        "/upload-and-chat",
        data={"user_id": "user_a1", "message": "Run this"},
        files={"file": ("payload.exe", fake_exe, "application/octet-stream")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "blocked"
    assert "unsupported file format" in data["answer"].lower()


def test_oversized_file_is_rejected():
    oversized_data = b"0" * (11 * 1024 * 1024)  # 11 MB

    response = client.post(
        "/upload-and-chat",
        data={"user_id": "user_a1", "message": "Large file"},
        files={"file": ("large.pdf", oversized_data, "application/pdf")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "blocked"
    assert "exceeds" in data["answer"].lower()
