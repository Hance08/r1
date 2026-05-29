from __future__ import annotations

import argparse
import os
import sys

from langchain_anthropic import ChatAnthropic

from src.agent.graph import build_graph


def main():
    parser = argparse.ArgumentParser(
        description="Threat Hunting Agent — analyze OPNsense firewall logs with AI"
    )
    parser.add_argument("query", nargs="?", help="Natural language threat hunting query")
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("HUNT_DATA_DIR", "data/logs"),
        help="Directory containing processed CSV log files (default: data/logs)",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("HUNT_MODEL", "claude-sonnet-4-20250514"),
        help="Claude model to use (default: claude-sonnet-4-20250514)",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Use local DuckDB execution instead of Docker sandbox",
    )
    args = parser.parse_args()

    if not args.query:
        args.query = input("Enter threat hunting query: ").strip()
        if not args.query:
            print("Error: empty query", file=sys.stderr)
            sys.exit(1)

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        print("Error: set ANTHROPIC_API_KEY environment variable", file=sys.stderr)
        sys.exit(1)

    llm = ChatAnthropic(model=args.model, api_key=api_key, max_tokens=4096)

    from src.agent.network_context import detect_network_context

    network_ctx = detect_network_context(args.data_dir)

    graph = build_graph(
        planner_llm=llm,
        sql_llm=llm,
        analyst_llm=llm,
        data_dir=args.data_dir,
        use_docker=not args.local,
    )

    mode = "local" if args.local else "Docker sandbox"
    print(f"Analyzing: {args.query}")
    print(f"Data directory: {args.data_dir}")
    print(f"Execution mode: {mode}")
    if network_ctx:
        print(f"Network context: auto-detected")
    print("-" * 60)

    initial_state = {
        "user_query": args.query,
        "schema_context": "",
        "network_context": network_ctx,
        "steps": [],
        "current_step_index": 0,
        "current_sql": "",
        "step_results": [],
        "error_message": "",
        "retry_count": 0,
        "max_retries": 3,
        "report": "",
        "status": "",
    }

    result = graph.invoke(initial_state)

    if result["status"] == "failed":
        print(f"\nAnalysis failed: {result['error_message']}", file=sys.stderr)
        sys.exit(1)

    for sr in result["step_results"]:
        status = "OK" if sr["success"] else "FAILED"
        print(f"\nStep {sr['step']}: {status}")
        print(f"  SQL: {sr['sql'][:100]}...")
        if sr["success"]:
            print(f"  Rows returned: {len(sr['data'] or [])}")
        else:
            print(f"  Error: {sr['error']}")

    print("\n" + "=" * 60)
    print(result["report"])


if __name__ == "__main__":
    main()
