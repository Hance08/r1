import json

import pytest
from fastapi.testclient import TestClient

from src.web.app import create_app
from src.web.history import init_db, create_run, finish_run
from src.preprocessing.parse_opnsense import CSV_HEADER


@pytest.fixture
def app(tmp_path):
    db_path = str(tmp_path / "test.db")
    data_dir = str(tmp_path / "logs")
    (tmp_path / "logs").mkdir()
    return create_app(data_dir=data_dir, db_path=db_path, use_docker=False)


@pytest.fixture
def client(app):
    return TestClient(app)


class TestGetIndex:
    def test_returns_200(self, client):
        response = client.get("/")
        assert response.status_code == 200

    def test_contains_query_form(self, client):
        response = client.get("/")
        assert 'name="query"' in response.text
        assert "hx-post" in response.text

    def test_contains_template_dropdown(self, client):
        response = client.get("/")
        assert "template-select" in response.text
        assert "Port Scan" in response.text

    def test_shows_history_runs(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        create_run(db_path, "run-abc", "find blocked IPs")
        finish_run(db_path, "run-abc", "success", "[]", "[]", "<p>Report</p>")

        client = TestClient(app)
        response = client.get("/")
        assert "find blocked IPs" in response.text


class TestPostAnalyze:
    def test_returns_sse_connect_partial(self, client):
        response = client.post("/analyze", data={"query": "find port scans"})
        assert response.status_code == 200
        assert "sse-connect" in response.text
        assert "/stream/" in response.text

    def test_rejects_empty_query(self, client):
        response = client.post("/analyze", data={"query": ""})
        assert response.status_code == 422 or "required" in response.text.lower() or response.status_code == 400

    def test_creates_run_in_db(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        client = TestClient(app)
        client.post("/analyze", data={"query": "test query"})

        from src.web.history import list_runs
        runs = list_runs(db_path)
        assert len(runs) == 1
        assert runs[0]["query"] == "test query"
        assert runs[0]["status"] == "running"


class TestGetHistory:
    def test_returns_run_report(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        create_run(db_path, "run-xyz", "test history")
        finish_run(
            db_path, "run-xyz", "success",
            json.dumps([{"step": 1, "description": "step one", "status": "success", "row_count": 5}]),
            "[]",
            "<h2>Test Report</h2>",
        )

        client = TestClient(app)
        response = client.get("/history/run-xyz")
        assert response.status_code == 200
        assert "Test Report" in response.text

    def test_returns_404_for_missing_run(self, client):
        response = client.get("/history/nonexistent")
        assert response.status_code == 404


class TestAnalyzeCaching:
    def test_cache_hit_returns_history_detail(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        create_run(db_path, "run-cached", "find port scans")
        finish_run(
            db_path, "run-cached", "success",
            json.dumps([{"step": 1, "description": "scan", "status": "success", "row_count": 3}]),
            "[]",
            "<h2>Cached Report</h2>",
        )

        client = TestClient(app)
        response = client.post("/analyze", data={"query": "find port scans"})
        assert response.status_code == 200
        assert "Cached Report" in response.text
        assert "來自快取" in response.text
        assert "sse-connect" not in response.text

    def test_cache_miss_returns_sse_connect(self, app):
        client = TestClient(app)
        response = client.post("/analyze", data={"query": "brand new query"})
        assert response.status_code == 200
        assert "sse-connect" in response.text

    def test_force_bypasses_cache(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        create_run(db_path, "run-cached-2", "find port scans")
        finish_run(
            db_path, "run-cached-2", "success",
            json.dumps([{"step": 1, "description": "scan", "status": "success", "row_count": 3}]),
            "[]",
            "<h2>Old Report</h2>",
        )

        client = TestClient(app)
        response = client.post("/analyze", data={"query": "find port scans", "force": "1"})
        assert response.status_code == 200
        assert "sse-connect" in response.text
        assert "來自快取" not in response.text


class TestCancelRoute:
    def test_cancel_returns_notice(self, client):
        response = client.post("/cancel/some-run-id")
        assert response.status_code == 200
        assert "已取消" in response.text

    def test_cancel_nonexistent_run_still_200(self, client):
        response = client.post("/cancel/nonexistent")
        assert response.status_code == 200


class TestDeleteRoute:
    def test_delete_single_run(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        create_run(db_path, "run-to-delete", "delete me")
        create_run(db_path, "run-to-keep", "keep me")

        client = TestClient(app)
        response = client.post("/delete/run-to-delete")
        assert response.status_code == 200
        assert "delete me" not in response.text
        assert "keep me" in response.text


class TestPurgeRoute:
    def test_purge_clears_all_history(self, app, tmp_path):
        db_path = str(tmp_path / "test.db")
        create_run(db_path, "run-1", "query one")
        create_run(db_path, "run-2", "query two")

        client = TestClient(app)
        response = client.post("/purge")
        assert response.status_code == 200
        assert "query one" not in response.text
        assert "query two" not in response.text
        assert "尚無查詢紀錄" in response.text


class TestUploadRoute:
    def test_upload_syslog_file(self, client, tmp_path):
        syslog_content = (
            "Jan  5 12:00:01 fw filterlog[1234]: "
            "6,,,1000000103,igb0,match,block,in,4,0x0,,64,12345,0,DF,6,tcp,60,"
            "192.168.1.100,10.0.0.1,54321,443,0,S,12345,,65535,,\n"
        )
        response = client.post(
            "/upload",
            files={"file": ("firewall.log", syslog_content.encode(), "text/plain")},
        )
        assert response.status_code == 200
        assert "已載入" in response.text

    def test_upload_csv_file(self, client, tmp_path):
        csv_content = ",".join(CSV_HEADER) + "\n" + ",".join(["v"] * len(CSV_HEADER)) + "\n"
        response = client.post(
            "/upload",
            files={"file": ("firewall.csv", csv_content.encode(), "text/csv")},
        )
        assert response.status_code == 200
        assert "已載入" in response.text

    def test_upload_invalid_file(self, client):
        response = client.post(
            "/upload",
            files={"file": ("garbage.txt", b"random nonsense\nmore junk\n", "text/plain")},
        )
        assert response.status_code == 200
        assert "錯誤" in response.text or "無法辨識" in response.text

    def test_upload_empty_file(self, client):
        response = client.post(
            "/upload",
            files={"file": ("empty.log", b"", "text/plain")},
        )
        assert response.status_code == 200
        assert "錯誤" in response.text or "為空" in response.text

    def test_upload_returns_updated_file_list(self, client, tmp_path):
        syslog_content = (
            "Jan  5 12:00:01 fw filterlog[1234]: "
            "6,,,1000000103,igb0,match,block,in,4,0x0,,64,12345,0,DF,6,tcp,60,"
            "192.168.1.100,10.0.0.1,54321,443,0,S,12345,,65535,,\n"
        )
        response = client.post(
            "/upload",
            files={"file": ("firewall.log", syslog_content.encode(), "text/plain")},
        )
        assert "uploaded_" in response.text


class TestFetchLogsRoute:
    def test_fetch_not_configured(self, client):
        response = client.post("/fetch-logs")
        assert response.status_code == 200
        assert "未設定" in response.text or "尚未設定" in response.text
