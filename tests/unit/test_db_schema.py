import sqlite3
from pathlib import Path

from cti.db.connection import get_connection, init_db

EXPECTED_TABLES = {
    "sources",
    "indicators",
    "endpoint_events",
    "endpoint_findings",
    "cloud_events",
    "cloud_findings",
    "correlations",
}


def test_init_db_creates_all_expected_tables(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"

    init_db(db_path)

    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    finally:
        conn.close()

    table_names = {row["name"] for row in rows}
    assert EXPECTED_TABLES <= table_names


def test_init_db_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"

    init_db(db_path)
    init_db(db_path)  # must not raise on re-run

    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    finally:
        conn.close()

    assert EXPECTED_TABLES <= {row["name"] for row in rows}


def test_get_connection_enables_foreign_keys(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    init_db(db_path)

    conn = get_connection(db_path)
    try:
        result = conn.execute("PRAGMA foreign_keys").fetchone()
    finally:
        conn.close()

    assert result[0] == 1


def test_indicators_table_enforces_unique_type_and_value(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    init_db(db_path)

    conn = get_connection(db_path)
    try:
        conn.execute(
            "INSERT INTO indicators (ioc_type, ioc_value, normalized_value) VALUES (?, ?, ?)",
            ("ip", "198.51.100.10", "198.51.100.10"),
        )
        conn.commit()

        try:
            conn.execute(
                "INSERT INTO indicators (ioc_type, ioc_value, normalized_value) VALUES (?, ?, ?)",
                ("ip", "198.51.100.10", "198.51.100.10"),
            )
            conn.commit()
            raised = False
        except sqlite3.IntegrityError:
            raised = True
    finally:
        conn.close()

    assert raised
