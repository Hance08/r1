"""Tests for auto-detection of network topology from log data."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from src.agent.network_context import detect_network_context
from src.preprocessing.parse_opnsense import CSV_HEADER


def _write_csv(path: Path, rows: list[dict]):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_HEADER)
        writer.writeheader()
        for row in rows:
            full = {col: "" for col in CSV_HEADER}
            full.update(row)
            writer.writerow(full)


def _row(**kwargs) -> dict:
    return kwargs


class TestDetectNetworkContext:
    def test_detects_wan_ip_from_pppoe_outbound(self, tmp_path):
        _write_csv(tmp_path / "logs.csv", [
            _row(interface="pppoe1", direction="out", src_ip="203.0.113.5", dst_ip="8.8.8.8", action="pass"),
            _row(interface="pppoe1", direction="in", src_ip="1.2.3.4", dst_ip="203.0.113.5", action="block"),
            _row(interface="hn0", direction="in", src_ip="10.0.1.5", dst_ip="10.0.1.1", action="pass"),
        ])
        ctx = detect_network_context(str(tmp_path))
        assert "203.0.113.5" in ctx
        assert "WAN" in ctx or "wan" in ctx.lower()

    def test_detects_interfaces(self, tmp_path):
        _write_csv(tmp_path / "logs.csv", [
            _row(interface="pppoe1", direction="out", src_ip="203.0.113.5", dst_ip="8.8.8.8", action="pass"),
            _row(interface="hn0", direction="in", src_ip="10.0.1.5", dst_ip="10.0.1.1", action="pass"),
        ])
        ctx = detect_network_context(str(tmp_path))
        assert "pppoe1" in ctx
        assert "hn0" in ctx

    def test_no_wan_ip_still_returns_context(self, tmp_path):
        """If only internal traffic, no WAN IP to detect but should not crash."""
        _write_csv(tmp_path / "logs.csv", [
            _row(interface="igb0", direction="in", src_ip="192.168.1.5", dst_ip="192.168.1.1", action="pass"),
        ])
        ctx = detect_network_context(str(tmp_path))
        assert isinstance(ctx, str)
        assert "igb0" in ctx

    def test_respects_selected_files(self, tmp_path):
        _write_csv(tmp_path / "a.csv", [
            _row(interface="pppoe1", direction="out", src_ip="203.0.113.5", dst_ip="8.8.8.8", action="pass"),
        ])
        _write_csv(tmp_path / "b.csv", [
            _row(interface="pppoe1", direction="out", src_ip="198.51.100.1", dst_ip="8.8.8.8", action="pass"),
        ])
        ctx = detect_network_context(str(tmp_path), selected_files=["a.csv"])
        assert "203.0.113.5" in ctx
        assert "198.51.100.1" not in ctx

    def test_warns_not_to_flag_wan_ip(self, tmp_path):
        """The context must explicitly say WAN IPs are NOT threats."""
        _write_csv(tmp_path / "logs.csv", [
            _row(interface="pppoe1", direction="out", src_ip="203.0.113.5", dst_ip="8.8.8.8", action="pass"),
        ])
        ctx = detect_network_context(str(tmp_path))
        # Should contain a warning about not flagging WAN IPs as threats
        lower = ctx.lower()
        assert "not" in lower or "不" in ctx or "非" in ctx

    def test_empty_data_returns_empty(self, tmp_path):
        _write_csv(tmp_path / "logs.csv", [])
        ctx = detect_network_context(str(tmp_path))
        assert ctx == ""
