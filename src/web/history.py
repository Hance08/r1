from __future__ import annotations

import sqlite3
from datetime import datetime, timezone


def init_db(db_path: str) -> None:
    """Create the runs table if it doesn't exist."""
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY,
                query TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'running',
                steps_json TEXT,
                results_json TEXT,
                report_html TEXT,
                created_at TEXT NOT NULL,
                finished_at TEXT
            )
        """)


def create_run(db_path: str, run_id: str, query: str) -> None:
    """Insert a new run with status='running'."""
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO runs (id, query, status, created_at) VALUES (?, ?, 'running', ?)",
            (run_id, query, now),
        )


def finish_run(
    db_path: str,
    run_id: str,
    status: str,
    steps_json: str,
    results_json: str,
    report_html: str,
) -> None:
    """Update a run with final results."""
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """UPDATE runs
               SET status = ?, steps_json = ?, results_json = ?,
                   report_html = ?, finished_at = ?
               WHERE id = ?""",
            (status, steps_json, results_json, report_html, now, run_id),
        )


def get_run(db_path: str, run_id: str) -> dict | None:
    """Get a single run by ID. Returns None if not found."""
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        return dict(row) if row else None


def find_cached_run(db_path: str, query: str) -> dict | None:
    """Find the most recent successful run matching the exact query string."""
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM runs WHERE query = ? AND status = 'success' "
            "ORDER BY created_at DESC LIMIT 1",
            (query,),
        ).fetchone()
        return dict(row) if row else None


def list_runs(db_path: str, limit: int = 50) -> list[dict]:
    """List recent runs, newest first."""
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM runs ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]


def delete_run(db_path: str, run_id: str) -> bool:
    """Delete a single run by ID. Returns True if a row was deleted."""
    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute("DELETE FROM runs WHERE id = ?", (run_id,))
        return cursor.rowcount > 0


def purge_runs(db_path: str, before_date: str) -> int:
    """Delete runs created before the given ISO date string. Returns count of deleted rows."""
    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM runs WHERE created_at < ?", (before_date,)
        )
        return cursor.rowcount
