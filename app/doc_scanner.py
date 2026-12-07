"""
LeakFence FlowGuard — Secure Document Scanner for PDF and XLSX.

Handles:
- File size validation (<= 10 MB, > 0 bytes).
- Format and magic-byte validation (rejects .xls and unsupported formats).
- PDF text extraction with pypdf (fails closed on image-only/empty text).
- Excel .xlsx text and formula extraction with openpyxl across all sheets (including hidden sheets).
- In-memory processing without writing sensitive raw data to disk.
"""

from __future__ import annotations

import io
import os
import zipfile
from typing import Any

import openpyxl
import pypdf

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB


def inspect_and_extract_document(
    filename: str,
    content_type: str | None,
    data: bytes,
) -> tuple[str, str | None]:
    """
    Validate and extract text from an uploaded document.
    
    Returns:
        (extracted_text, error_message)
        If error_message is not None, processing MUST fail closed.
    """
    # 1. Size checks
    if len(data) == 0:
        return "", "Upload rejected: File is empty (0 bytes)."

    if len(data) > MAX_UPLOAD_BYTES:
        return "", f"Upload rejected: File exceeds the maximum allowed size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MB."

    safe_filename = os.path.basename(filename or "document")
    lower_fn = safe_filename.lower()

    # 2. Check for legacy .xls
    if lower_fn.endswith(".xls") or content_type == "application/vnd.ms-excel":
        return "", "Legacy binary Excel files (.xls) are unsupported due to security and parsing risks. Please upload in .xlsx format."

    # 3. PDF Processing
    if lower_fn.endswith(".pdf") or content_type == "application/pdf":
        if not data.startswith(b"%PDF-"):
            return "", "Invalid PDF document: Magic header does not match PDF specification."

        try:
            reader = pypdf.PdfReader(io.BytesIO(data))
            text_parts: list[str] = []
            for i, page in enumerate(reader.pages):
                page_text = page.extract_text()
                if page_text:
                    text_parts.append(page_text.strip())

            full_text = "\n".join(text_parts).strip()
            if not full_text:
                return "", "Could not inspect document: PDF contains no extractable text or is image-only. AI processing denied (OCR is not supported)."

            return full_text, None

        except Exception as e:
            return "", f"Could not inspect document: PDF parsing failed ({type(e).__name__})."

    # 4. XLSX Processing
    if lower_fn.endswith(".xlsx") or content_type in (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/zip",
    ):
        if not data.startswith(b"PK\x03\x04"):
            return "", "Invalid Excel file: Magic header does not match OpenXML spreadsheet format."

        try:
            # Check if it's a valid zip archive
            if not zipfile.is_zipfile(io.BytesIO(data)):
                return "", "Invalid Excel file: Corrupt zip container."

            wb = openpyxl.load_workbook(io.BytesIO(data), data_only=False, read_only=False)
            extracted_cells: list[str] = []

            # Inspect ALL worksheets, including hidden sheets
            for sheet in wb.worksheets:
                sheet_header = f"[Sheet: {sheet.title} (state: {sheet.sheet_state})]"
                extracted_cells.append(sheet_header)

                for row in sheet.iter_rows(values_only=False):
                    row_vals: list[str] = []
                    for cell in row:
                        if cell.value is not None:
                            val_str = str(cell.value).strip()
                            if val_str:
                                row_vals.append(val_str)
                    if row_vals:
                        extracted_cells.append(" | ".join(row_vals))

            full_text = "\n".join(extracted_cells).strip()
            # If only sheet headers and no cell values
            content_lines = [line for line in extracted_cells if not line.startswith("[Sheet:")]
            if not content_lines:
                return "", "Could not inspect document: Excel spreadsheet contains no cell text."

            return full_text, None

        except Exception as e:
            return "", f"Could not inspect document: Excel parsing failed ({type(e).__name__})."

    # 5. Unsupported formats
    return "", "Unsupported file format. Only .pdf and .xlsx files are supported."
