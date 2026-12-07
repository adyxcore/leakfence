"""
Tests for app/detector.py:
- Valid Luhn card detection with separators (spaces, hyphens).
- Candidate card validation with Luhn.
- CVV and expiry detection.
- Redaction and no raw leakage.
- Benign numbers (phone numbers, non-Luhn order IDs) are not marked as cards.
- JSON-formatted messages.
"""

from app.detector import detect_and_mask, luhn_checksum_valid


def test_luhn_algorithm():
    # Valid synthetic test Visa
    assert luhn_checksum_valid("4111111111111111") is True
    # Valid synthetic test Mastercard
    assert luhn_checksum_valid("5500000000000004") is True
    # Invalid numbers
    assert luhn_checksum_valid("4111111111111112") is False
    assert luhn_checksum_valid("1234567890123456") is False
    # Short length
    assert luhn_checksum_valid("9876543210") is False


def test_card_with_spaces_and_cvv_detected():
    text = "Payment details: 4111 1111 1111 1111, CVV: 789, exp 11/27"
    sanitized, findings = detect_and_mask(text)
    categories = [f.category for f in findings]
    assert "payment_card" in categories
    assert "4111" not in sanitized
    assert "789" not in sanitized
    assert "[REDACTED_PAYMENT_CARD]" in sanitized


def test_card_with_hyphens_detected():
    text = "Card number 4111-1111-1111-1111 for billing"
    sanitized, findings = detect_and_mask(text)
    categories = [f.category for f in findings]
    assert "payment_card" in categories
    assert "4111" not in sanitized
    assert "[REDACTED_PAYMENT_CARD]" in sanitized


def test_benign_ordinary_number_not_card():
    # Phone number is 10 digits
    text = "Order status for reference 9876543210"
    sanitized, findings = detect_and_mask(text)
    categories = [f.category for f in findings]
    assert "payment_card" not in categories
    assert "phone" in categories


def test_benign_16_digit_non_luhn_not_card():
    # 16-digit number that fails Luhn checksum
    text = "Internal tracking ref 1234567890123456"
    sanitized, findings = detect_and_mask(text)
    categories = [f.category for f in findings]
    assert "payment_card" not in categories


def test_pasted_json_format_detected():
    text = '{"account_id": "acc_123", "card_number": "4111 1111 1111 1111", "cvv": "456", "exp": "05/29"}'
    sanitized, findings = detect_and_mask(text)
    categories = [f.category for f in findings]
    assert "payment_card" in categories
    assert "4111" not in sanitized
    assert "456" not in sanitized
