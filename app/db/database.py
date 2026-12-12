"""Async SQLite WAL database manager and idempotent system policy seeder."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path

import aiosqlite

SCHEMA_PATH = Path(__file__).with_name("schema.sql")

SYSTEM_POLICIES: tuple[tuple[str, str, str, str], ...] = (
    # (name, entity_type, risk_level, action)
    ("builtin_api_key", "API_KEY", "RESTRICTED", "LOCAL_ONLY"),
    ("builtin_private_key", "PRIVATE_KEY", "RESTRICTED", "LOCAL_ONLY"),
    ("builtin_db_uri_credentials", "DB_URI_CREDENTIALS", "RESTRICTED", "LOCAL_ONLY"),
    ("builtin_high_entropy_secret", "HIGH_ENTROPY_SECRET", "RESTRICTED", "LOCAL_ONLY"),
    ("builtin_credit_card", "CREDIT_CARD", "RESTRICTED", "LOCAL_ONLY"),
    ("builtin_iban", "IBAN", "RESTRICTED", "LOCAL_ONLY"),
    ("builtin_ua_rnokpp", "UA_RNOKPP", "RESTRICTED", "LOCAL_ONLY"),
    ("builtin_ua_edrpou", "UA_EDRPOU", "RESTRICTED", "LOCAL_ONLY"),
    ("builtin_person", "PERSON", "INTERNAL", "SPLIT_EXECUTION"),
    ("builtin_organization", "ORGANIZATION", "INTERNAL", "SPLIT_EXECUTION"),
    ("builtin_email", "EMAIL", "INTERNAL", "SPLIT_EXECUTION"),
    ("builtin_phone", "PHONE", "INTERNAL", "SPLIT_EXECUTION"),
    ("builtin_ip_address", "IP_ADDRESS", "INTERNAL", "SPLIT_EXECUTION"),
    ("builtin_address", "ADDRESS", "INTERNAL", "SPLIT_EXECUTION"),
    ("builtin_money_amount", "MONEY_AMOUNT", "INTERNAL", "SPLIT_EXECUTION"),
    ("builtin_date_of_birth", "DATE_OF_BIRTH", "INTERNAL", "SPLIT_EXECUTION"),
    ("builtin_contract_id", "CONTRACT_ID", "INTERNAL", "SPLIT_EXECUTION"),
    ("builtin_location", "LOCATION", "PUBLIC", "ALLOW"),
)


class Database:
    """Manages aiosqlite connections with WAL pragmas and schema initialization."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    def _ensure_parent_dir(self) -> None:
        if self.db_path != ":memory:" and not self.db_path.startswith("file:"):
            Path(self.db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

    @asynccontextmanager
    async def connection(self) -> AsyncIterator[aiosqlite.Connection]:
        """Open a configured SQLite connection with WAL and foreign keys enabled."""
        self._ensure_parent_dir()
        conn = await aiosqlite.connect(self.db_path)
        conn.row_factory = aiosqlite.Row
        try:
            await conn.execute("PRAGMA journal_mode = WAL;")
            await conn.execute("PRAGMA synchronous = NORMAL;")
            await conn.execute("PRAGMA foreign_keys = ON;")
            await conn.execute("PRAGMA busy_timeout = 5000;")
            yield conn
        finally:
            await conn.close()

    async def init_db(self) -> None:
        """Create database tables, indexes, and seed default system policies."""
        schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
        async with self.connection() as conn:
            await conn.executescript(schema_sql)
            # executescript commits automatically; re-apply pragmas on this connection
            await conn.execute("PRAGMA journal_mode = WAL;")
            await conn.execute("PRAGMA foreign_keys = ON;")
            await self._seed_system_policies(conn)
            await conn.commit()

    async def _seed_system_policies(self, conn: aiosqlite.Connection) -> None:
        now_iso = datetime.now(UTC).isoformat()
        rows = [
            (
                name,
                entity_type,
                "BUILTIN",
                None,
                0.70,
                risk_level,
                action,
                1,
                1,
                now_iso,
            )
            for name, entity_type, risk_level, action in SYSTEM_POLICIES
        ]
        await conn.executemany(
            """
            INSERT OR IGNORE INTO policies (
                name, entity_type, detector_type, pattern, min_confidence,
                risk_level, action, is_system, is_active, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
