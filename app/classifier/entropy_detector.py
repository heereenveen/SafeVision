"""Shannon entropy detector with context gating and code-aware false-positive filters."""

import math
from collections import Counter
from collections.abc import Sequence

import regex

from app.classifier.base import DetectedEntity, DetectorSource
from app.db.repository import PolicyRecord

_TOKEN_RE = regex.compile(
    r"(?<![A-Za-z0-9_+\-/])[A-Za-z0-9_+\-/]{20,}={0,2}(?![A-Za-z0-9_+\-/=])"
)
_HEX_RE = regex.compile(r"^[0-9a-fA-F]{20,}$")
_UUID_RE = regex.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_GIT_SHA1_RE = regex.compile(r"^[0-9a-f]{40}$")
_CONTEXT_MARKER_RE = regex.compile(
    r"(?i)(?:token|secret|key|auth|password|passwd|bearer|credential)"
)
_URL_SPAN_RE = regex.compile(r"https?://[^\s\"'<>]+")

HEX_ENTROPY_THRESHOLD = 3.3
BASE64_ENTROPY_THRESHOLD = 4.2
MIN_TOKEN_LENGTH = 20
CONTEXT_WINDOW_CHARS = 60


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


class EntropyDetector:
    """Detects high-entropy secret tokens near auth/secret context keywords."""

    def detect(self, text: str, policies: Sequence[PolicyRecord] = ()) -> list[DetectedEntity]:
        del policies  # Thresholds and context rules are deterministic per spec.
        url_spans = [
            (m.start(), m.end())
            for m in _URL_SPAN_RE.finditer(text, timeout=0.05)
        ]

        findings: list[DetectedEntity] = []
        for match in _TOKEN_RE.finditer(text, timeout=0.05):
            raw_token = match.group(0).strip("-=")
            if len(raw_token) < MIN_TOKEN_LENGTH:
                continue

            start, end = match.start(), match.end()
            if self._is_excluded_code_token(text, start, end, raw_token, url_spans):
                continue

            if not self._has_nearby_context(text, start):
                continue

            is_hex = _HEX_RE.fullmatch(raw_token) is not None
            threshold = HEX_ENTROPY_THRESHOLD if is_hex else BASE64_ENTROPY_THRESHOLD
            entropy = shannon_entropy(raw_token)
            if entropy < threshold:
                continue

            confidence = min(0.99, round(0.75 + (entropy - threshold) * 0.15, 2))
            findings.append(
                DetectedEntity(
                    entity_type="HIGH_ENTROPY_SECRET",
                    start=start,
                    end=end,
                    confidence=confidence,
                    source=DetectorSource.ENTROPY,
                    rule_name="shannon_entropy_hex" if is_hex else "shannon_entropy_base64",
                )
            )
        return findings

    @staticmethod
    def _is_excluded_code_token(
        text: str,
        start: int,
        end: int,
        token: str,
        url_spans: list[tuple[int, int]],
    ) -> bool:
        if _UUID_RE.fullmatch(token):
            return True
        if _GIT_SHA1_RE.fullmatch(token):
            return True
        # Exclude tokens embedded inside URLs without userinfo credentials.
        for u_start, u_end in url_spans:
            if u_start <= start and end <= u_end and "@" not in text[u_start:u_end]:
                return True
        # Exclude typical filesystem / URL paths with multiple slash segments.
        if token.startswith("/") and token.count("/") >= 2:
            return True
        return token.count("/") >= 3

    @staticmethod
    def _has_nearby_context(text: str, token_start: int) -> bool:
        line_start = text.rfind("\n", 0, token_start) + 1
        window_start = max(line_start, token_start - CONTEXT_WINDOW_CHARS)
        prefix = text[window_start:token_start]
        return _CONTEXT_MARKER_RE.search(prefix) is not None
