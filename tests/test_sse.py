from src.web.sse_format import format_sse


class TestFormatSse:
    def test_single_line_data(self):
        result = format_sse("steps", "<p>hello</p>")
        assert result == "event: steps\ndata: <p>hello</p>\n\n"

    def test_multi_line_data(self):
        html = "<div>\n  <p>line1</p>\n  <p>line2</p>\n</div>"
        result = format_sse("report", html)
        lines = result.split("\n")
        assert lines[0] == "event: report"
        assert lines[1] == "data: <div>"
        assert lines[2] == "data:   <p>line1</p>"
        assert lines[3] == "data:   <p>line2</p>"
        assert lines[4] == "data: </div>"
        assert lines[5] == ""
        assert lines[6] == ""

    def test_empty_data(self):
        result = format_sse("ping", "")
        assert result == "event: ping\ndata: \n\n"

    def test_preserves_event_name(self):
        result = format_sse("planner_done", "<p>ok</p>")
        assert result.startswith("event: planner_done\n")
