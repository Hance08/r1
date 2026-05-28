#!/usr/bin/env python3
"""Container entrypoint for threat-hunter-sandbox.

Loads CSV logs into DuckDB, executes a SQL query, outputs JSON to stdout.
Designed to run inside a Docker container with read-only mounts.
"""
from __future__ import annotations

import glob
import json
import sys

import duckdb

ROW_LIMIT = 500


def run_query(data_dir: str, query_file: str, row_limit: int = ROW_LIMIT) -> dict:
    csv_pattern = f"{data_dir}/*.csv"
    csv_files = glob.glob(csv_pattern)
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")

    with open(query_file) as f:
        sql = f.read().strip()

    if not sql:
        raise ValueError("Empty SQL query")

    conn = duckdb.connect(":memory:")
    conn.execute(
        f"CREATE TABLE firewall_logs AS "
        f"SELECT * FROM read_csv_auto('{csv_pattern}', header=true)"
    )

    result = conn.execute(sql)
    columns = [desc[0] for desc in result.description]
    rows = result.fetchmany(row_limit)

    json_rows = []
    for row in rows:
        json_row = []
        for v in row:
            if isinstance(v, (str, int, float, bool, type(None))):
                json_row.append(v)
            else:
                json_row.append(str(v))
        json_rows.append(json_row)

    conn.close()

    return {
        "columns": columns,
        "rows": json_rows,
        "row_count": len(json_rows),
    }


def main():
    try:
        output = run_query("/data/logs", "/query.sql")
        print(json.dumps(output))
    except Exception as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
