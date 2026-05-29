from __future__ import annotations

import csv
from pathlib import Path

import pytest

from src.web.log_manager import save_uploaded_file, list_log_files, save_api_logs
from src.preprocessing.parse_opnsense import CSV_HEADER


@pytest.fixture
def data_dir(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    return d


SAMPLE_SYSLOG = (
    "Jan  5 12:00:01 fw filterlog[1234]: "
    "6,,,1000000103,igb0,match,block,in,4,0x0,,64,12345,0,DF,6,tcp,60,"
    "192.168.1.100,10.0.0.1,54321,443,0,S,12345,,65535,,\n"
)


SAMPLE_CSV_CONTENT = (
    ",".join(CSV_HEADER) + "\n"
    "2024-01-05T12:00:01,fw,6,,,,igb0,match,block,in,4,0x0,64,60,tcp,"
    "192.168.1.100,10.0.0.1,54321,443,S,,,,,\n"
)


class TestSaveUploadedFile:
    def _write_tmp(self, tmp_path, name, content):
        """Helper: write content to a temp file and return its path."""
        p = tmp_path / name
        p.write_bytes(content if isinstance(content, bytes) else content.encode())
        return p

    def test_syslog_format_detected_and_converted(self, data_dir, tmp_path):
        fp = self._write_tmp(tmp_path, "fw.log", SAMPLE_SYSLOG)
        result = save_uploaded_file(data_dir, "firewall.log", fp)
        assert result["format"] == "syslog"
        assert result["rows"] >= 1
        assert (data_dir / result["filename"]).exists()

    def test_csv_format_detected_and_copied(self, data_dir, tmp_path):
        fp = self._write_tmp(tmp_path, "fw.csv", SAMPLE_CSV_CONTENT)
        result = save_uploaded_file(data_dir, "firewall.csv", fp)
        assert result["format"] == "csv"
        assert result["rows"] >= 1
        assert (data_dir / result["filename"]).exists()

    def test_csv_output_has_correct_header(self, data_dir, tmp_path):
        fp = self._write_tmp(tmp_path, "fw.log", SAMPLE_SYSLOG)
        result = save_uploaded_file(data_dir, "firewall.log", fp)
        out_path = data_dir / result["filename"]
        with open(out_path) as f:
            reader = csv.reader(f)
            header = next(reader)
        assert header == CSV_HEADER

    def test_unknown_format_raises_error(self, data_dir, tmp_path):
        fp = self._write_tmp(tmp_path, "junk.txt", b"this is not a valid log format\nrandom text\n")
        with pytest.raises(ValueError, match="無法辨識"):
            save_uploaded_file(data_dir, "garbage.txt", fp)

    def test_empty_file_raises_error(self, data_dir, tmp_path):
        fp = self._write_tmp(tmp_path, "empty.log", b"")
        with pytest.raises(ValueError, match="檔案為空"):
            save_uploaded_file(data_dir, "empty.log", fp)


class TestListLogFiles:
    def test_empty_dir(self, data_dir):
        assert list_log_files(data_dir) == []

    def test_lists_csv_files_with_size(self, data_dir):
        f = data_dir / "test.csv"
        f.write_text("a,b,c\n1,2,3\n")
        result = list_log_files(data_dir)
        assert len(result) == 1
        assert result[0]["name"] == "test.csv"
        assert result[0]["size"] > 0

    def test_ignores_non_csv_files(self, data_dir):
        (data_dir / "notes.txt").write_text("hello")
        (data_dir / "data.csv").write_text("a,b\n1,2\n")
        result = list_log_files(data_dir)
        assert len(result) == 1
        assert result[0]["name"] == "data.csv"

    def test_sorted_newest_first(self, data_dir):
        import time
        (data_dir / "old.csv").write_text("a\n1\n")
        time.sleep(0.05)
        (data_dir / "new.csv").write_text("a\n1\n")
        result = list_log_files(data_dir)
        assert result[0]["name"] == "new.csv"


SAMPLE_API_ROW = {
    "__timestamp__": "2024-01-05T12:00:01",
    "action": "block",
    "interface": "igb0",
    "dir": "in",
    "ipversion": "4",
    "proto": "tcp",
    "src": "192.168.1.100",
    "dst": "10.0.0.1",
    "srcport": "54321",
    "dstport": "443",
    "tcpflags": "S",
    "length": "60",
    "ttl": "64",
    "rid": "6",
    "label": "Default deny",
}


class TestSaveApiLogs:
    def test_saves_rows_as_csv(self, data_dir):
        result = save_api_logs(data_dir, [SAMPLE_API_ROW])
        assert result["rows"] == 1
        assert (data_dir / result["filename"]).exists()

    def test_csv_has_correct_header(self, data_dir):
        result = save_api_logs(data_dir, [SAMPLE_API_ROW])
        out_path = data_dir / result["filename"]
        with open(out_path) as f:
            reader = csv.reader(f)
            header = next(reader)
        assert header == CSV_HEADER

    def test_field_mapping(self, data_dir):
        result = save_api_logs(data_dir, [SAMPLE_API_ROW])
        out_path = data_dir / result["filename"]
        with open(out_path) as f:
            reader = csv.DictReader(f)
            row = next(reader)
        assert row["timestamp"] == "2024-01-05T12:00:01"
        assert row["src_ip"] == "192.168.1.100"
        assert row["dst_ip"] == "10.0.0.1"
        assert row["action"] == "block"
        assert row["protocol"] == "tcp"
        assert row["src_port"] == "54321"
        assert row["dst_port"] == "443"

    def test_empty_rows_raises(self, data_dir):
        with pytest.raises(ValueError, match="沒有資料"):
            save_api_logs(data_dir, [])

    def test_missing_fields_default_to_empty(self, data_dir):
        minimal_row = {"__timestamp__": "2024-01-05T12:00:01", "action": "pass"}
        result = save_api_logs(data_dir, [minimal_row])
        out_path = data_dir / result["filename"]
        with open(out_path) as f:
            reader = csv.DictReader(f)
            row = next(reader)
        assert row["src_ip"] == ""
        assert row["seq"] == ""


class TestIntegration:
    def test_uploaded_file_appears_in_list(self, data_dir, tmp_path):
        fp = tmp_path / "fw.log"
        fp.write_text(SAMPLE_SYSLOG)
        result = save_uploaded_file(data_dir, "firewall.log", fp)
        files = list_log_files(data_dir)
        assert any(f["name"] == result["filename"] for f in files)

    def test_api_saved_file_appears_in_list(self, data_dir):
        result = save_api_logs(data_dir, [SAMPLE_API_ROW])
        files = list_log_files(data_dir)
        assert any(f["name"] == result["filename"] for f in files)

    def test_multiple_uploads_all_listed(self, data_dir, tmp_path):
        import time
        for i in range(3):
            fp = tmp_path / f"fw{i}.log"
            fp.write_text(SAMPLE_SYSLOG)
            save_uploaded_file(data_dir, f"fw{i}.log", fp)
            time.sleep(1.1)  # ensure different timestamps
        files = list_log_files(data_dir)
        assert len(files) == 3
