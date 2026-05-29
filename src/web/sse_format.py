from __future__ import annotations


def format_sse(event: str, data: str) -> str:
    """Format an SSE event with named event type and HTML data.

    Each line of data is prefixed with 'data: ' per the SSE spec.
    The message ends with a blank line to signal completion.
    """
    lines = data.split("\n")
    data_section = "\n".join(f"data: {line}" for line in lines)
    return f"event: {event}\n{data_section}\n\n"
