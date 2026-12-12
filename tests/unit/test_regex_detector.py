"""Unit tests for Layer 1 RegexDetector, checksum validators, and ReDoS timeout."""

import time

from app.classifier.regex_detector import (
    RegexDetector,
    validate_iban,
    validate_luhn,
    validate_ua_rnokpp,
)
from app.db.repository import PolicyRecord


def _make_ua_iban(bban_25_digits: str) -> str:
    rearranged = f"{bban_25_digits}301000"
    check_digits = 98 - (int(rearranged) % 97)
    return f"UA{check_digits:02d}{bban_25_digits}"


def test_luhn_validator() -> None:
    assert validate_luhn("4532 0151 1283 0366") is True
    assert validate_luhn("4532-0151-1283-0367") is False
    assert validate_luhn("0000000000000000") is False
    assert validate_luhn("123456") is False


def test_ua_iban_validator() -> None:
    valid_iban = _make_ua_iban("3223130000026007233566001")
    assert len(valid_iban) == 29
    assert validate_iban(valid_iban) is True

    spaced_iban = " ".join(valid_iban[i : i + 4] for i in range(0, len(valid_iban), 4))
    assert validate_iban(spaced_iban) is True

    broken_checksum = valid_iban[:-1] + ("0" if valid_iban[-1] != "0" else "1")
    assert validate_iban(broken_checksum) is False
    assert validate_iban("UA21322313000002600723356600") is False  # 28 chars


def test_ua_rnokpp_validator() -> None:
    assert validate_ua_rnokpp("3123456789") is True
    assert validate_ua_rnokpp("3123456780") is False
    assert validate_ua_rnokpp("0671234562") is False  # UA mobile prefix without context


def test_regex_detector_secrets_and_ids() -> None:
    detector = RegexDetector()
    valid_iban = _make_ua_iban("3052990000026001234567890")
    sample = (
        f"OPENAI=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456\n"
        f"AWS=AKIAIOSFODNN7EXAMPLE\n"
        f"GH=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n"
        f"STRIPE=sk_live_51H7xYzAbCdEfGhIjKlMnOpQr\n"
        f"SLACK=xoxb-123456789012-123456789012-abcdef123456\n"
        f"JWT=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n"
        f"-----BEGIN RSA PRIVATE KEY-----\n"
        f"DB=postgres://admin:superpass@db.internal:5432/prod\n"
        f"IBAN={valid_iban}\n"
        f"CARD=4532 0151 1283 0366\n"
        f"RNOKPP=3123456789\n"
        f"ЄДРПОУ 12345678\n"
        f"email: user.name@company.ua phone: +380671234567 ip: 192.168.10.25\n"
    )
    findings = detector.detect(sample)
    found_types = {f.entity_type for f in findings}
    assert {
        "API_KEY",
        "PRIVATE_KEY",
        "DB_URI_CREDENTIALS",
        "IBAN",
        "CREDIT_CARD",
        "UA_RNOKPP",
        "UA_EDRPOU",
        "EMAIL",
        "PHONE",
        "IP_ADDRESS",
    }.issubset(found_types)

    # Bare 8 digits without EDRPOU context must not trigger UA_EDRPOU.
    bare_eight = detector.detect("Order number 12345678 is ready.")
    assert all(f.entity_type != "UA_EDRPOU" for f in bare_eight)


def test_regex_detector_redos_protection() -> None:
    detector = RegexDetector()
    evil_policy = PolicyRecord(
        id=99,
        name="evil_redos",
        entity_type="CUSTOM_SECRET",
        detector_type="CUSTOM_REGEX",
        pattern=r"(a+)+$",
        min_confidence=0.70,
        risk_level="RESTRICTED",
        action="LOCAL_ONLY",
        is_system=False,
        is_active=True,
        updated_at="2026-01-01T00:00:00+00:00",
    )
    started = time.perf_counter()
    findings = detector.detect("a" * 50 + "!", policies=[evil_policy])
    elapsed = time.perf_counter() - started
    assert findings == []
    assert elapsed < 0.5
