"""Unit tests for SQLite WAL schema, idempotent seeding, and monotonic sessions."""

from pathlib import Path

import aiosqlite
import pytest

from app.db.database import SYSTEM_POLICIES, Database
from app.db.repository import Repository


@pytest.mark.asyncio
async def test_database_wal_schema_and_idempotent_seed(tmp_path: Path) -> None:
    db_path = tmp_path / "wal_test.db"
    db = Database(str(db_path))
    await db.init_db()
    # Second call must remain idempotent.
    await db.init_db()

    async with db.connection() as conn:
        mode_row = await (await conn.execute("PRAGMA journal_mode;")).fetchone()
        fk_row = await (await conn.execute("PRAGMA foreign_keys;")).fetchone()
        assert mode_row is not None and str(mode_row[0]).lower() == "wal"
        assert fk_row is not None and int(fk_row[0]) == 1

        tables_cursor = await conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
        )
        tables = {row["name"] for row in await tables_cursor.fetchall()}
        assert tables == {
            "sessions",
            "requests_log",
            "pii_detections",
            "policies",
            "vault_sessions",
        }

        policies_cursor = await conn.execute(
            "SELECT COUNT(*) AS cnt FROM policies WHERE is_system=1;"
        )
        count_row = await policies_cursor.fetchone()
        assert count_row is not None and int(count_row["cnt"]) == len(SYSTEM_POLICIES)

        with pytest.raises(aiosqlite.IntegrityError):
            await conn.execute(
                """
                INSERT INTO sessions (
                    session_id, created_at, last_active_at, highest_risk_level
                ) VALUES ('bad', '2026-01-01', '2026-01-01', 'INVALID_RISK')
                """
            )


@pytest.mark.asyncio
async def test_session_state_updates_monotonically(tmp_path: Path) -> None:
    db = Database(str(tmp_path / "session_test.db"))
    await db.init_db()
    repo = Repository(db)

    session = await repo.get_or_create_session("s-1")
    assert session.is_tainted is False
    assert session.highest_risk_level == "PUBLIC"

    internal_session = await repo.update_session_state(
        "s-1", is_tainted=False, risk_level="INTERNAL"
    )
    assert internal_session.is_tainted is False
    assert internal_session.highest_risk_level == "INTERNAL"

    tainted_session = await repo.update_session_state(
        "s-1", is_tainted=True, risk_level="RESTRICTED"
    )
    assert tainted_session.is_tainted is True
    assert tainted_session.highest_risk_level == "RESTRICTED"

    # Subsequent clean PUBLIC turn must never clear is_tainted or downgrade highest_risk_level.
    after_clean = await repo.update_session_state("s-1", is_tainted=False, risk_level="PUBLIC")
    assert after_clean.is_tainted is True
    assert after_clean.highest_risk_level == "RESTRICTED"
