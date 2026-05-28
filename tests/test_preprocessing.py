import csv
import io
from pathlib import Path

from src.preprocessing.parse_opnsense import parse_filterlog_line, convert_file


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
