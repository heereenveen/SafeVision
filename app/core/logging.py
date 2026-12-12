"""Sanitized structured JSON logging that blocks raw prompts and secret leakage."""

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

import regex

FORBIDDEN_LOG_FIELDS: frozenset[str] = frozenset(
    {
        "prompt",
        "content",
        "messages",
        "encrypted_value",
        "authorization",
        "api_key",
        "secret",
        "password",
        "raw_text",
        "sanitized_prompt",
    }
)

ALLOWED_LOG_METADATA_FIELDS: tuple[str, ...] = (
    "request_id",
    "session_id",
    "route",
    "risk_level",
    "text_length",
    "entity_types",
    "entities_detected",
    "classification_ms",
    "inference_ms",
    "status_code",
    "error_code",
    "fallback_used",
    "rule_name",
)

_SECRET_REDACTION_PATTERNS: tuple[regex.Pattern[str], ...] = (
    regex.compile(r"sk-(?:proj-|live-|svcacct-)?[A-Za-z0-9_-]{12,}"),
    regex.compile(r"Bearer\s+[A-Za-z0-9._-]+"),
    regex.compile(r"AKIA[0-9A-Z]{16}"),
    regex.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    regex.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    regex.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    regex.compile(r"(?:postgres(?:ql)?|mongodb(?:\+srv)?|rediss?|mysql)://[^\s]+"),
)

_KEY_VALUE_REDACTION_PATTERN = regex.compile(
    r"(?i)\b("
    + "|".join(sorted(FORBIDDEN_LOG_FIELDS))
    + r")\b\s*([=:])\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)


def sanitize_text(value: str) -> str:
    """Redact known secret patterns and forbidden key=value pairs from log strings."""
    result = value
    try:
        result = _KEY_VALUE_REDACTION_PATTERN.sub(r"\1\2[REDACTED]", result, timeout=0.05)
        for pattern in _SECRET_REDACTION_PATTERNS:
            result = pattern.sub("[REDACTED]", result, timeout=0.05)
    except TimeoutError:
        return "[LOG_SANITIZATION_TIMEOUT]"
    return result


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).lower() in FORBIDDEN_LOG_FIELDS:
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = _sanitize_value(v)
        return sanitized
    if isinstance(value, (list, tuple)):
        items = [_sanitize_value(item) for item in value]
        return tuple(items) if isinstance(value, tuple) else items
    return value


class SanitizedLogFilter(logging.Filter):
    """Logging filter that strips forbidden fields and secret patterns from LogRecords."""

    def filter(self, record: logging.LogRecord) -> bool:
        for field_name in FORBIDDEN_LOG_FIELDS:
            if field_name in record.__dict__:
                record.__dict__[field_name] = "[REDACTED]"

        if record.args:
            record.args = _sanitize_value(record.args)
            if isinstance(record.msg, str):
                try:
                    record.msg = sanitize_text(record.getMessage())
                    record.args = None
                except Exception:
                    pass
        elif isinstance(record.msg, str):
            record.msg = sanitize_text(record.msg)
        elif isinstance(record.msg, dict):
            record.msg = _sanitize_value(record.msg)

        if record.exc_info and record.exc_info[1] is not None:
            exc_type = type(record.exc_info[1]).__name__
            exc_msg = sanitize_text(str(record.exc_info[1]))
            record.exc_info = None
            record.exc_text = f"{exc_type}: {exc_msg}"

        return True


class JsonLogFormatter(logging.Formatter):
    """Formats sanitized log records as single-line JSON."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": sanitize_text(record.getMessage()),
        }
        for key in ALLOWED_LOG_METADATA_FIELDS:
            if key in record.__dict__ and record.__dict__[key] is not None:
                payload[key] = _sanitize_value(record.__dict__[key])
        if record.exc_text:
            payload["exception"] = sanitize_text(record.exc_text)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str = "INFO") -> None:
    """Configure root and uvicorn loggers with sanitized JSON output."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    handler.addFilter(SanitizedLogFilter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(numeric_level)
    root_logger.addHandler(handler)

    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(logger_name)
        uv_logger.handlers.clear()
        uv_logger.propagate = True
        uv_logger.setLevel(numeric_level)
