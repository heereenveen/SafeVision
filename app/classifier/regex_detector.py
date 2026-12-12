"""Deterministic regex and checksum-based detector with ReDoS timeout protection."""

import ipaddress
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass

import regex

from app.classifier.base import DetectedEntity, DetectorSource
from app.db.repository import PolicyRecord

logger = logging.getLogger(__name__)

REGEX_TIMEOUT_SECONDS = 0.05
MAX_CUSTOM_REGEX_LENGTH = 256

_RNOKPP_WEIGHTS: tuple[int, ...] = (-1, 5, 7, 9, 4, 6, 10, 5, 7)
_UA_MOBILE_PREFIXES: tuple[str, ...] = (
    "039",
    "050",
    "063",
    "066",
    "067",
    "068",
    "073",
    "091",
    "092",
    "093",
    "094",
    "095",
    "096",
    "097",
    "098",
    "099",
)
_EDRPOU_CONTEXT_RE = regex.compile(
    r"(?i)(?:єдрпоу|едрпоу|edrpou|\bкод\b)",
)
_RNOKPP_CONTEXT_RE = regex.compile(
    r"(?i)(?:рнокпп|іпн|інн|rnokpp|ipn|tin)",
)


def validate_luhn(raw: str) -> bool:
    """Validate a payment card number using the Luhn mod-10 checksum."""
    digits = raw.replace(" ", "").replace("-", "")
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def validate_iban(raw: str) -> bool:
    """Validate IBAN structure, UA 29-char length, and ISO 7064 mod-97 checksum."""
    normalized = raw.replace(" ", "").replace("-", "").upper()
    if not regex.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", normalized):
        return False

    if normalized.startswith("UA") and (len(normalized) != 29 or not normalized[4:].isdigit()):
        return False

    rearranged = normalized[4:] + normalized[:4]
    numeric_str = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric_str) % 97 == 1


def validate_ua_rnokpp(raw: str, has_context: bool = False) -> bool:
    """Validate Ukrainian 10-digit RNOKPP (tax ID) checksum and birth-day range."""
    if not raw.isdigit() or len(raw) != 10:
        return False

    days = int(raw[:5])
    if not (1 <= days <= 55000):
        return False

    # Avoid misclassifying 10-digit Ukrainian mobile numbers as RNOKPP when context is absent.
    if not has_context and raw.startswith(_UA_MOBILE_PREFIXES):
        return False

    weighted_sum = sum(int(raw[i]) * _RNOKPP_WEIGHTS[i] for i in range(9))
    expected_check = (weighted_sum % 11) % 10
    return expected_check == int(raw[9])


def _validate_ip(raw: str) -> bool:
    try:
        ipaddress.ip_address(raw)
        return True
    except ValueError:
        return False


def _validate_phone(raw: str) -> bool:
    digits = "".join(ch for ch in raw if ch.isdigit())
    return 10 <= len(digits) <= 15


def _validate_edrpou(text: str, start: int, end: int) -> bool:
    window_start = max(0, start - 40)
    window_end = min(len(text), end + 40)
    window = text[window_start:window_end]
    try:
        return _EDRPOU_CONTEXT_RE.search(window, timeout=REGEX_TIMEOUT_SECONDS) is not None
    except TimeoutError:
        return False


def _validate_rnokpp_match(text: str, start: int, end: int) -> bool:
    window_start = max(0, start - 40)
    window_end = min(len(text), end + 40)
    window = text[window_start:window_end]
    try:
        has_context = _RNOKPP_CONTEXT_RE.search(window, timeout=REGEX_TIMEOUT_SECONDS) is not None
    except TimeoutError:
        has_context = False
    return validate_ua_rnokpp(text[start:end], has_context=has_context)


@dataclass(frozen=True, slots=True)
class _BuiltinRule:
    name: str
    entity_type: str
    pattern: regex.Pattern[str]
    confidence: float = 1.0
    validator: Callable[[str], bool] | None = None
    context_validator: Callable[[str, int, int], bool] | None = None


_BUILTIN_RULES: tuple[_BuiltinRule, ...] = (
    # RESTRICTED secrets & keys
    _BuiltinRule(
        name="openai_api_key",
        entity_type="API_KEY",
        pattern=regex.compile(
            r"(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-|live-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
        ),
    ),
    _BuiltinRule(
        name="aws_access_key",
        entity_type="API_KEY",
        pattern=regex.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
    ),
    _BuiltinRule(
        name="github_token",
        entity_type="API_KEY",
        pattern=regex.compile(
            r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])"
        ),
    ),
    _BuiltinRule(
        name="stripe_live_key",
        entity_type="API_KEY",
        pattern=regex.compile(r"(?<![A-Za-z0-9_])[sr]k_live_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    ),
    _BuiltinRule(
        name="slack_token",
        entity_type="API_KEY",
        pattern=regex.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9-])"),
    ),
    _BuiltinRule(
        name="bearer_jwt",
        entity_type="API_KEY",
        pattern=regex.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
        ),
        confidence=0.98,
    ),
    _BuiltinRule(
        name="private_key_header",
        entity_type="PRIVATE_KEY",
        pattern=regex.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    _BuiltinRule(
        name="db_uri_credentials",
        entity_type="DB_URI_CREDENTIALS",
        pattern=regex.compile(
            r"(?:postgres(?:ql)?|mongodb(?:\+srv)?|rediss?|mysql|amqp)://[^/\s:@]*:[^/\s@]+@[^\s]+"
        ),
    ),
    # Financial & Government IDs with checksums
    _BuiltinRule(
        name="iban",
        entity_type="IBAN",
        pattern=regex.compile(
            r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}(?![A-Za-z0-9])"
        ),
        validator=validate_iban,
    ),
    _BuiltinRule(
        name="credit_card",
        entity_type="CREDIT_CARD",
        pattern=regex.compile(r"(?<![A-Za-z0-9])\d(?:[ -]?\d){12,18}(?![A-Za-z0-9])"),
        confidence=0.95,
        validator=validate_luhn,
    ),
    _BuiltinRule(
        name="ua_rnokpp",
        entity_type="UA_RNOKPP",
        pattern=regex.compile(r"(?<!\d)\d{10}(?!\d)"),
        confidence=0.92,
        context_validator=_validate_rnokpp_match,
    ),
    _BuiltinRule(
        name="ua_edrpou",
        entity_type="UA_EDRPOU",
        pattern=regex.compile(r"(?<!\d)\d{8}(?!\d)"),
        confidence=0.88,
        context_validator=_validate_edrpou,
    ),
    # Structured PII (INTERNAL)
    _BuiltinRule(
        name="email",
        entity_type="EMAIL",
        pattern=regex.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])"
        ),
    ),
    _BuiltinRule(
        name="ipv4",
        entity_type="IP_ADDRESS",
        pattern=regex.compile(
            r"(?<![0-9.])(?:25[0-5]|2[0-4]\d|1?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|1?\d\d?)){3}(?![0-9.])"
        ),
        confidence=0.95,
        validator=_validate_ip,
    ),
    _BuiltinRule(
        name="ipv6",
        entity_type="IP_ADDRESS",
        pattern=regex.compile(r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])"),
        confidence=0.90,
        validator=_validate_ip,
    ),
    _BuiltinRule(
        name="phone",
        entity_type="PHONE",
        pattern=regex.compile(
            r"(?<!\d)(?:\+38[\s.-]?0\d{2}[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}|"
            r"0(?:39|50|63|66|67|68|73|91|92|93|94|95|96|97|98|99)[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}|"
            r"\+[1-9]\d{1,2}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3}[\s.-]?\d{2,4}(?:[\s.-]?\d{2,4})?)(?!\d)"
        ),
        confidence=0.92,
        validator=_validate_phone,
    ),
)


class RegexDetector:
    """Detects secrets, financial/government IDs, PII, and custom regex/keyword policies."""

    def detect(self, text: str, policies: Sequence[PolicyRecord] = ()) -> list[DetectedEntity]:
        findings: list[DetectedEntity] = []

        for rule in _BUILTIN_RULES:
            try:
                for match in rule.pattern.finditer(text, timeout=REGEX_TIMEOUT_SECONDS):
                    matched = match.group(0)
                    if rule.validator is not None and not rule.validator(matched):
                        continue
                    if rule.context_validator is not None and not rule.context_validator(
                        text, match.start(), match.end()
                    ):
                        continue
                    findings.append(
                        DetectedEntity(
                            entity_type=rule.entity_type,
                            start=match.start(),
                            end=match.end(),
                            confidence=rule.confidence,
                            source=DetectorSource.REGEX,
                            rule_name=rule.name,
                        )
                    )
            except TimeoutError:
                logger.warning("Regex rule timed out", extra={"rule_name": rule.name})

        for policy in policies:
            if not policy.is_active or policy.detector_type == "BUILTIN" or not policy.pattern:
                continue
            findings.extend(self._run_custom_policy(text, policy))

        return findings

    def _run_custom_policy(self, text: str, policy: PolicyRecord) -> list[DetectedEntity]:
        pattern_str = policy.pattern or ""
        if len(pattern_str) > MAX_CUSTOM_REGEX_LENGTH:
            logger.warning(
                "Custom policy pattern exceeded max length",
                extra={"rule_name": policy.name},
            )
            return []

        try:
            if policy.detector_type == "KEYWORD_LIST":
                keywords = [kw.strip() for kw in pattern_str.split(",") if kw.strip()]
                if not keywords:
                    return []
                escaped = "|".join(regex.escape(kw) for kw in keywords)
                compiled = regex.compile(rf"(?i)(?<!\w)(?:{escaped})(?!\w)")
            else:
                compiled = regex.compile(pattern_str)
        except regex.error:
            logger.warning("Invalid custom regex pattern skipped", extra={"rule_name": policy.name})
            return []

        results: list[DetectedEntity] = []
        try:
            for match in compiled.finditer(text, timeout=REGEX_TIMEOUT_SECONDS):
                if match.start() == match.end():
                    continue
                results.append(
                    DetectedEntity(
                        entity_type=policy.entity_type,
                        start=match.start(),
                        end=match.end(),
                        confidence=1.0,
                        source=DetectorSource.REGEX,
                        rule_name=policy.name,
                    )
                )
        except TimeoutError:
            logger.warning(
                "Custom regex rule timed out (ReDoS guard)",
                extra={"rule_name": policy.name},
            )
        return results
