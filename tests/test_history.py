import sqlite3
from pathlib import Path

from src.web.history import init_db, create_run, finish_run, get_run, list_runs, find_cached_run, purge_runs


class TestInitDb:
    def test_creates_runs_table(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)

        conn = sqlite3.connect(db_path)
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='runs'"
        )
        assert cursor.fetchone() is not None
        conn.close()

    def test_idempotent(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        init_db(db_path)  # should not raise

        conn = sqlite3.connect(db_path)
        tables = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='runs'"
        ).fetchone()[0]
        assert tables == 1
        conn.close()


class TestCreateRun:
    def test_inserts_run_with_running_status(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")

        run = get_run(db_path, "run-1")
        assert run is not None
        assert run["id"] == "run-1"
        assert run["query"] == "find blocked IPs"
        assert run["status"] == "running"
        assert run["created_at"] is not None
        assert run["finished_at"] is None


class TestFinishRun:
    def test_updates_status_and_results(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")
        finish_run(
            db_path,
            run_id="run-1",
            status="success",
            steps_json='[{"step": 1}]',
            results_json='[{"success": true}]',
            report_html="<h2>Report</h2>",
        )

        run = get_run(db_path, "run-1")
        assert run["status"] == "success"
        assert run["report_html"] == "<h2>Report</h2>"
        assert run["finished_at"] is not None


class TestGetRun:
    def test_returns_none_for_missing_id(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        assert get_run(db_path, "nonexistent") is None


class TestListRuns:
    def test_returns_newest_first(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "first query")
        create_run(db_path, "run-2", "second query")
        create_run(db_path, "run-3", "third query")

        runs = list_runs(db_path)
        assert len(runs) == 3
        assert runs[0]["id"] == "run-3"
        assert runs[2]["id"] == "run-1"

    def test_respects_limit(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        for i in range(10):
            create_run(db_path, f"run-{i}", f"query {i}")

        runs = list_runs(db_path, limit=3)
        assert len(runs) == 3

    def test_empty_db_returns_empty_list(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        assert list_runs(db_path) == []


class TestFindCachedRun:
    def test_returns_none_when_no_match(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        assert find_cached_run(db_path, "nonexistent query") is None

    def test_returns_successful_run_for_exact_match(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")
        finish_run(db_path, "run-1", "success", '[{"step": 1}]', "[]", "<p>Report</p>")

        cached = find_cached_run(db_path, "find blocked IPs")
        assert cached is not None
        assert cached["id"] == "run-1"
        assert cached["status"] == "success"

    def test_ignores_failed_runs(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")
        finish_run(db_path, "run-1", "failed", "[]", "[]", "")
        assert find_cached_run(db_path, "find blocked IPs") is None

    def test_ignores_running_runs(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-1", "find blocked IPs")
        assert find_cached_run(db_path, "find blocked IPs") is None

    def test_returns_most_recent_match(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        create_run(db_path, "run-old", "find blocked IPs")
        finish_run(db_path, "run-old", "success", "[]", "[]", "<p>Old</p>")
        create_run(db_path, "run-new", "find blocked IPs")
        finish_run(db_path, "run-new", "success", "[]", "[]", "<p>New</p>")
        cached = find_cached_run(db_path, "find blocked IPs")
        assert cached["id"] == "run-new"


class TestPurgeRuns:
    def test_deletes_runs_before_date(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        import sqlite3
        with sqlite3.connect(db_path) as conn:
            conn.execute(
                "INSERT INTO runs (id, query, status, created_at) VALUES (?, ?, ?, ?)",
                ("old-run", "old query", "success", "2026-01-01T00:00:00"),
            )
            conn.execute(
                "INSERT INTO runs (id, query, status, created_at) VALUES (?, ?, ?, ?)",
                ("new-run", "new query", "success", "2026-06-01T00:00:00"),
            )
        deleted = purge_runs(db_path, "2026-05-01T00:00:00")
        assert deleted == 1
        assert get_run(db_path, "old-run") is None
        assert get_run(db_path, "new-run") is not None

    def test_returns_zero_when_nothing_to_purge(self, tmp_path):
        db_path = str(tmp_path / "test.db")
        init_db(db_path)
        deleted = purge_runs(db_path, "2020-01-01T00:00:00")
        assert deleted == 0
