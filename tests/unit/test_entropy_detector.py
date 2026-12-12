"""Unit tests for Shannon EntropyDetector and code-aware false-positive exclusions."""

from app.classifier.entropy_detector import EntropyDetector, shannon_entropy


def test_shannon_entropy_thresholds() -> None:
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaa") == 0.0
    assert shannon_entropy("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b") >= 3.3
    assert shannon_entropy("xK9mP2vQ8rT5wZ1nB4cJ7yL0sF6hD3gA") >= 4.2


def test_entropy_detector_detects_secrets_with_context() -> None:
    detector = EntropyDetector()
    text = (
        "api_key=xK9mP2vQ8rT5wZ1nB4cJ7yL0sF6hD3gA\n"
        "secret_hex: 9f86d081884c7d659a2feaa0c55ad015\n"
    )
    findings = detector.detect(text)
    assert len(findings) == 2
    assert all(f.entity_type == "HIGH_ENTROPY_SECRET" for f in findings)


def test_entropy_detector_ignores_code_false_positives() -> None:
    detector = EntropyDetector()
    clean_code = (
        "token=550e8400-e29b-41d4-a716-446655440000\n"
        "key=a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\n"
        "endpoint=https://cdn.example.com/assets/bundles/xK9mP2vQ8rT5wZ1nB4cJ7yL0sF6hD3gA/app.js\n"
        "plain_random_identifier = xK9mP2vQ8rT5wZ1nB4cJ7yL0sF6hD3gA\n"
        "short_token=abc123XYZ\n"
    )
    findings = detector.detect(clean_code)
    assert findings == []
