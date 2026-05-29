from __future__ import annotations

import argparse
import os
import sys

import uvicorn

from src.web.app import create_app


def main():
    parser = argparse.ArgumentParser(
        description="Threat Hunter Web UI — analyze firewall logs from your browser"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind to (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to listen on (default: 8000)",
    )
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("HUNT_DATA_DIR", "data/logs"),
        help="Directory containing processed CSV log files (default: data/logs)",
    )
    parser.add_argument(
        "--db",
        default=os.environ.get("HUNT_DB_PATH", "data/history.db"),
        help="SQLite database path for query history (default: data/history.db)",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Use local DuckDB execution instead of Docker sandbox",
    )
    args = parser.parse_args()

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        print("Error: set ANTHROPIC_API_KEY environment variable", file=sys.stderr)
        sys.exit(1)

    app = create_app(
        data_dir=args.data_dir,
        db_path=args.db,
        use_docker=not args.local,
    )

    mode = "local DuckDB" if args.local else "Docker sandbox"
    print(f"Threat Hunter Web UI")
    print(f"Data directory: {args.data_dir}")
    print(f"Execution mode: {mode}")
    print(f"Database: {args.db}")
    print(f"Starting server at http://{args.host}:{args.port}")
    print("-" * 50)

    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
