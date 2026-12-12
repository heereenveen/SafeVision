"""Typed repository operations over SQLite tables."""

from dataclasses import dataclass
from datetime import UTC, datetime

from app.db.database import Database

_RISK_ORDER: dict[str, int] = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "RESTRICTED": 2,
}


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """Represents a row from the sessions table."""

    session_id: str
    created_at: str
    last_active_at: str
    is_tainted: bool
    highest_risk_level: str
    history_policy: str


@dataclass(frozen=True, slots=True)
class PolicyRecord:
    """Represents a row from the policies table."""

    id: int
    name: str
    entity_type: str
    detector_type: str
    pattern: str | None
    min_confidence: float
    risk_level: str
    action: str
    is_system: bool
    is_active: bool
    updated_at: str


@dataclass(frozen=True, slots=True)
class RequestLogCreate:
    """Metadata payload to insert into requests_log (zero raw secrets)."""

    id: str
    session_id: str
    timestamp: str
    risk_level: str
    route_taken: str
    provider_used: str
    model_used: str
    fallback_used: bool
    classification_ms: int
    inference_ms: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    estimated_saved_usd: float = 0.0
    status_code: int = 200
    error_code: str | None = None
    sanitized_preview: str | None = None


@dataclass(frozen=True, slots=True)
class DetectionLogCreate:
    """Metadata payload to insert into pii_detections (entity type & confidence only)."""

    entity_type: str
    detector_source: str
    confidence: float
    action_taken: str


class Repository:
    """Async repository for sessions, policies, request logs, and detections."""

    def __init__(self, db: Database) -> None:
        self._db = db

    async def get_or_create_session(
        self,
        session_id: str,
        history_policy: str = "STICKY_LOCAL",
    ) -> SessionRecord:
        """Fetch an existing session or create a clean one atomically."""
        now_iso = datetime.now(UTC).isoformat()
        async with self._db.connection() as conn:
            await conn.execute(
                """
                INSERT OR IGNORE INTO sessions (
                    session_id, created_at, last_active_at, is_tainted,
                    highest_risk_level, history_policy
                ) VALUES (?, ?, ?, 0, 'PUBLIC', ?)
                """,
                (session_id, now_iso, now_iso, history_policy),
            )
            await conn.commit()
            cursor = await conn.execute(
                """
                SELECT session_id, created_at, last_active_at, is_tainted,
                       highest_risk_level, history_policy
                FROM sessions
                WHERE session_id = ?
                """,
                (session_id,),
            )
            row = await cursor.fetchone()
            assert row is not None
            return SessionRecord(
                session_id=row["session_id"],
                created_at=row["created_at"],
                last_active_at=row["last_active_at"],
                is_tainted=bool(row["is_tainted"]),
                highest_risk_level=row["highest_risk_level"],
                history_policy=row["history_policy"],
            )

    async def update_session_state(
        self,
        session_id: str,
        is_tainted: bool,
        risk_level: str,
    ) -> SessionRecord:
        """Monotonically update session taint and highest risk level."""
        now_iso = datetime.now(UTC).isoformat()
        async with self._db.connection() as conn:
            cursor = await conn.execute(
                """
                SELECT session_id, created_at, last_active_at, is_tainted,
                       highest_risk_level, history_policy
                FROM sessions
                WHERE session_id = ?
                """,
                (session_id,),
            )
            row = await cursor.fetchone()
            if row is None:
                raise ValueError(f"Session {session_id} does not exist")

            new_tainted = bool(row["is_tainted"]) or is_tainted
            existing_rank = _RISK_ORDER.get(row["highest_risk_level"], 0)
            incoming_rank = _RISK_ORDER.get(risk_level, 0)
            new_highest_risk = (
                risk_level if incoming_rank > existing_rank else row["highest_risk_level"]
            )

            await conn.execute(
                """
                UPDATE sessions
                SET last_active_at = ?,
                    is_tainted = ?,
                    highest_risk_level = ?
                WHERE session_id = ?
                """,
                (now_iso, int(new_tainted), new_highest_risk, session_id),
            )
            await conn.commit()
            return SessionRecord(
                session_id=row["session_id"],
                created_at=row["created_at"],
                last_active_at=now_iso,
                is_tainted=new_tainted,
                highest_risk_level=new_highest_risk,
                history_policy=row["history_policy"],
            )

    async def get_active_policies(self) -> list[PolicyRecord]:
        """Return all active routing policies ordered by id."""
        async with self._db.connection() as conn:
            cursor = await conn.execute(
                """
                SELECT id, name, entity_type, detector_type, pattern, min_confidence,
                       risk_level, action, is_system, is_active, updated_at
                FROM policies
                WHERE is_active = 1
                ORDER BY id ASC
                """
            )
            rows = await cursor.fetchall()
            return [
                PolicyRecord(
                    id=row["id"],
                    name=row["name"],
                    entity_type=row["entity_type"],
                    detector_type=row["detector_type"],
                    pattern=row["pattern"],
                    min_confidence=float(row["min_confidence"]),
                    risk_level=row["risk_level"],
                    action=row["action"],
                    is_system=bool(row["is_system"]),
                    is_active=bool(row["is_active"]),
                    updated_at=row["updated_at"],
                )
                for row in rows
            ]

    async def insert_request_log(self, entry: RequestLogCreate) -> None:
        """Persist request audit metadata without raw prompt content."""
        async with self._db.connection() as conn:
            await conn.execute(
                """
                INSERT INTO requests_log (
                    id, session_id, timestamp, risk_level, route_taken,
                    provider_used, model_used, fallback_used, sanitized_preview,
                    classification_ms, inference_ms, prompt_tokens, completion_tokens,
                    estimated_cost_usd, estimated_saved_usd, status_code, error_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.id,
                    entry.session_id,
                    entry.timestamp,
                    entry.risk_level,
                    entry.route_taken,
                    entry.provider_used,
                    entry.model_used,
                    int(entry.fallback_used),
                    entry.sanitized_preview,
                    entry.classification_ms,
                    entry.inference_ms,
                    entry.prompt_tokens,
                    entry.completion_tokens,
                    entry.estimated_cost_usd,
                    entry.estimated_saved_usd,
                    entry.status_code,
                    entry.error_code,
                ),
            )
            await conn.commit()

    async def insert_pii_detections(
        self,
        request_id: str,
        detections: list[DetectionLogCreate],
    ) -> None:
        """Persist non-sensitive detection metadata for a request."""
        if not detections:
            return
        async with self._db.connection() as conn:
            await conn.executemany(
                """
                INSERT INTO pii_detections (
                    request_id, entity_type, detector_source, confidence, action_taken
                ) VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        request_id,
                        d.entity_type,
                        d.detector_source,
                        d.confidence,
                        d.action_taken,
                    )
                    for d in detections
                ],
            )
            await conn.commit()

    async def check_health(self) -> dict[str, str | bool]:
        """Verify SQLite connectivity and journal mode."""
        try:
            async with self._db.connection() as conn:
                cursor = await conn.execute("PRAGMA journal_mode;")
                row = await cursor.fetchone()
                mode = str(row[0]) if row else "unknown"
                await conn.execute("SELECT 1;")
                return {"available": True, "journal_mode": mode}
        except Exception:
            return {"available": False, "journal_mode": "unknown"}
