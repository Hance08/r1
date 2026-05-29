import csv
import io
from pathlib import Path

from src.preprocessing.parse_opnsense import (
    parse_filterlog_line, convert_file, is_filterlog_line,
)


# --- BSD syslog format (traditional) ---
SAMPLE_TCP_LINE = (
    'Jan 15 10:30:00 OPNsense filterlog[21039]: '
    '5,,,01000000103,igb0,match,block,in,4,0x0,,64,12345,0,none,6,tcp,60,'
    '192.168.1.100,10.0.0.1,54321,443,0,S,1234567890,,65535,,mss'
)

SAMPLE_UDP_LINE = (
    'Jan 15 10:30:02 OPNsense filterlog[21039]: '
    '8,,,01000000105,igb1,match,pass,out,4,0x0,,128,23456,0,none,17,udp,76,'
    '10.0.0.5,8.8.8.8,12345,53,48'
)

SAMPLE_ICMP_LINE = (
    'Jan 15 10:30:03 OPNsense filterlog[21039]: '
    '3,,,01000000101,igb0,match,block,in,4,0x0,,64,34567,0,none,1,icmp,84,'
    '192.168.1.200,10.0.0.1,8,0'
)

# --- OPNsense WebUI export format (ISO timestamp + tab-separated) ---
WEBUI_TCP_LINE = (
    "2026-05-29T13:41:05\tInformational\tfilterlog\t"
    "7,,,02f4bab031b57d1e30553ce08e0ec131,pppoe1,match,block,in,4,0x0,,56,39890,0,DF,6,tcp,60,"
    "172.68.195.29,125.229.183.27,24832,53,0,S,4053308408,,65535,,mss;sackOK;TS;nop;wscale"
)

WEBUI_UDP_LINE = (
    "2026-05-29T13:41:05\tInformational\tfilterlog\t"
    "7,,,02f4bab031b57d1e30553ce08e0ec131,pppoe1,match,block,in,4,0x0,,97,1949,0,none,17,udp,65,"
    "74.125.74.146,125.229.183.27,54490,53,45"
)

WEBUI_PASS_LINE = (
    "2026-05-29T13:41:05\tInformational\tfilterlog\t"
    "22,,,acd1d80df9edf04d9999abfe187429ac,pppoe1,match,pass,out,4,0x2,0,127,28035,0,DF,6,tcp,52,"
    "125.229.183.27,20.42.73.26,24131,443,0,SEC,3703721345,,64240,,mss;nop;wscale;nop;nop;sackOK"
)


class TestParseFilterlogLine:
    def test_tcp_line(self):
        row = parse_filterlog_line(SAMPLE_TCP_LINE, year=2024)
        assert row["src_ip"] == "192.168.1.100"
        assert row["dst_ip"] == "10.0.0.1"
        assert row["src_port"] == 54321
        assert row["dst_port"] == 443
        assert row["protocol"] == "tcp"
        assert row["action"] == "block"
        assert row["direction"] == "in"
        assert row["tcp_flags"] == "S"
        assert row["interface"] == "igb0"
        assert row["timestamp"] == "2024-01-15T10:30:00"

    def test_udp_line(self):
        row = parse_filterlog_line(SAMPLE_UDP_LINE, year=2024)
        assert row["src_ip"] == "10.0.0.5"
        assert row["dst_ip"] == "8.8.8.8"
        assert row["src_port"] == 12345
        assert row["dst_port"] == 53
        assert row["protocol"] == "udp"
        assert row["action"] == "pass"
        assert row["tcp_flags"] is None
        assert row["icmp_type"] is None

    def test_icmp_line(self):
        row = parse_filterlog_line(SAMPLE_ICMP_LINE, year=2024)
        assert row["src_ip"] == "192.168.1.200"
        assert row["dst_ip"] == "10.0.0.1"
        assert row["protocol"] == "icmp"
        assert row["icmp_type"] == 8
        assert row["icmp_code"] == 0
        assert row["src_port"] is None
        assert row["dst_port"] is None

    def test_malformed_line_returns_none(self):
        result = parse_filterlog_line("this is not a filterlog line", year=2024)
        assert result is None

    def test_empty_line_returns_none(self):
        result = parse_filterlog_line("", year=2024)
        assert result is None


class TestParseWebUIFormat:
    """Test OPNsense WebUI export format (ISO timestamp + tabs)."""

    def test_webui_tcp_line(self):
        row = parse_filterlog_line(WEBUI_TCP_LINE)
        assert row is not None
        assert row["src_ip"] == "172.68.195.29"
        assert row["dst_ip"] == "125.229.183.27"
        assert row["src_port"] == 24832
        assert row["dst_port"] == 53
        assert row["protocol"] == "tcp"
        assert row["action"] == "block"
        assert row["direction"] == "in"
        assert row["interface"] == "pppoe1"
        assert row["timestamp"] == "2026-05-29T13:41:05"

    def test_webui_udp_line(self):
        row = parse_filterlog_line(WEBUI_UDP_LINE)
        assert row is not None
        assert row["src_ip"] == "74.125.74.146"
        assert row["dst_ip"] == "125.229.183.27"
        assert row["src_port"] == 54490
        assert row["dst_port"] == 53
        assert row["protocol"] == "udp"
        assert row["action"] == "block"

    def test_webui_pass_outbound(self):
        row = parse_filterlog_line(WEBUI_PASS_LINE)
        assert row is not None
        assert row["action"] == "pass"
        assert row["direction"] == "out"
        assert row["src_ip"] == "125.229.183.27"
        assert row["dst_ip"] == "20.42.73.26"
        assert row["dst_port"] == 443

    def test_webui_preserves_iso_timestamp(self):
        row = parse_filterlog_line(WEBUI_TCP_LINE)
        assert row["timestamp"] == "2026-05-29T13:41:05"

    def test_webui_no_hostname(self):
        """WebUI format has no hostname field."""
        row = parse_filterlog_line(WEBUI_TCP_LINE)
        assert row["hostname"] == ""


class TestIsFilterlogLine:
    def test_bsd_syslog_detected(self):
        assert is_filterlog_line(SAMPLE_TCP_LINE) is True

    def test_webui_format_detected(self):
        assert is_filterlog_line(WEBUI_TCP_LINE) is True

    def test_random_text_not_detected(self):
        assert is_filterlog_line("this is not a filterlog line") is False

    def test_empty_line_not_detected(self):
        assert is_filterlog_line("") is False

    def test_csv_header_not_detected(self):
        assert is_filterlog_line("timestamp,src_ip,dst_ip,action") is False


class TestConvertFile:
    def test_convert_sample_file(self, tmp_path: Path):
        sample_input = tmp_path / "input.txt"
        sample_output = tmp_path / "output.csv"

        sample_input.write_text(
            SAMPLE_TCP_LINE + "\n" + SAMPLE_UDP_LINE + "\n" + SAMPLE_ICMP_LINE + "\n"
        )

        convert_file(sample_input, sample_output, year=2024)

        reader = csv.DictReader(sample_output.open())
        rows = list(reader)
        assert len(rows) == 3
        assert rows[0]["protocol"] == "tcp"
        assert rows[1]["protocol"] == "udp"
        assert rows[2]["protocol"] == "icmp"

    def test_convert_webui_format(self, tmp_path: Path):
        """WebUI export format should also be convertible."""
        sample_input = tmp_path / "webui.log"
        sample_output = tmp_path / "output.csv"

        sample_input.write_text(
            WEBUI_TCP_LINE + "\n" + WEBUI_UDP_LINE + "\n" + WEBUI_PASS_LINE + "\n"
        )

        rows_written = convert_file(sample_input, sample_output)

        reader = csv.DictReader(sample_output.open())
        rows = list(reader)
        assert rows_written == 3
        assert len(rows) == 3
        assert rows[0]["src_ip"] == "172.68.195.29"
        assert rows[1]["protocol"] == "udp"
        assert rows[2]["action"] == "pass"

    def test_convert_mixed_formats(self, tmp_path: Path):
        """Should handle a mix of BSD syslog and WebUI lines."""
        sample_input = tmp_path / "mixed.log"
        sample_output = tmp_path / "output.csv"

        sample_input.write_text(
            SAMPLE_TCP_LINE + "\n" + WEBUI_UDP_LINE + "\n"
        )

        rows_written = convert_file(sample_input, sample_output, year=2024)
        assert rows_written == 2
