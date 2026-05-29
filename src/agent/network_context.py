"""Auto-detect network topology from firewall log data.

Runs lightweight SQL queries to identify WAN IPs, interface roles,
and active subnets — injected into schema_context so the LLM
understands the local network and avoids false positives.
"""

from __future__ import annotations

import duckdb

from src.agent.nodes.executor import _build_csv_source


def detect_network_context(
    data_dir: str,
    selected_files: list[str] | None = None,
) -> str:
    """Detect network topology from log data.

    Returns a context string describing WAN IPs and interface roles,
    or empty string if no data is available.
    """
    csv_source = _build_csv_source(data_dir, selected_files)

    try:
        conn = duckdb.connect(":memory:")
        conn.execute(f"""
            CREATE TABLE firewall_logs AS
            SELECT * FROM read_csv_auto({csv_source}, header=true)
        """)

        row_count = conn.execute("SELECT COUNT(*) FROM firewall_logs").fetchone()[0]
        if row_count == 0:
            conn.close()
            return ""

        wan_ips = _detect_wan_ips(conn)
        interfaces = _detect_interfaces(conn)
        conn.close()

        return _format_context(wan_ips, interfaces)

    except Exception:
        # Pre-analysis failure should not block the main pipeline
        return ""


def _detect_wan_ips(conn: duckdb.DuckDBPyConnection) -> list[str]:
    """Find local WAN IPs from outbound traffic on WAN-like interfaces."""
    rows = conn.execute("""
        SELECT DISTINCT src_ip
        FROM firewall_logs
        WHERE direction = 'out'
          AND (interface LIKE 'pppoe%' OR interface LIKE 'wan%')
          AND src_ip IS NOT NULL
          AND src_ip != ''
          AND NOT (src_ip LIKE '10.%'
                   OR src_ip LIKE '172.16.%'
                   OR src_ip LIKE '172.17.%'
                   OR src_ip LIKE '172.18.%'
                   OR src_ip LIKE '172.19.%'
                   OR src_ip LIKE '172.2_.%'
                   OR src_ip LIKE '172.30.%'
                   OR src_ip LIKE '172.31.%'
                   OR src_ip LIKE '192.168.%')
        LIMIT 10
    """).fetchall()
    return [r[0] for r in rows]


def _detect_interfaces(conn: duckdb.DuckDBPyConnection) -> list[dict]:
    """Detect active interfaces and classify as WAN or LAN."""
    rows = conn.execute("""
        SELECT
            interface,
            CASE
                WHEN interface LIKE 'pppoe%' OR interface LIKE 'wan%' THEN 'WAN'
                ELSE 'LAN'
            END AS role,
            COUNT(*) AS total
        FROM firewall_logs
        WHERE interface IS NOT NULL AND interface != ''
        GROUP BY interface
        ORDER BY total DESC
        LIMIT 20
    """).fetchall()
    return [{"name": r[0], "role": r[1], "count": r[2]} for r in rows]


def _format_context(wan_ips: list[str], interfaces: list[dict]) -> str:
    """Format detected topology as a context string for the LLM."""
    lines = ["Network topology (auto-detected from log data):"]

    if wan_ips:
        ip_list = ", ".join(wan_ips)
        lines.append(f"- Local WAN IP(s): {ip_list}")
        lines.append(
            "  CRITICAL: These are this firewall's OWN public addresses, "
            "NOT external attackers. Do not flag them as threats."
        )
    else:
        lines.append("- No WAN IP detected (possibly internal-only logs)")

    if interfaces:
        wan_ifaces = [i["name"] for i in interfaces if i["role"] == "WAN"]
        lan_ifaces = [i["name"] for i in interfaces if i["role"] == "LAN"]
        if wan_ifaces:
            lines.append(f"- WAN interfaces: {', '.join(wan_ifaces)}")
        if lan_ifaces:
            lines.append(f"- LAN interfaces: {', '.join(lan_ifaces)}")

    return "\n".join(lines)
