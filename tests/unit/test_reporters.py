import json

import pytest

from src.log_analyzer.reporters import (
    format_json_report,
    format_text_report,
    get_reporter
)


def test_get_reporter_returns_formatters():
    assert get_reporter("text") is format_text_report
    assert get_reporter("json") is format_json_report


def test_get_reporter_rejects_unknown_format():
    with pytest.raises(ValueError):
        get_reporter("xml")


def test_json_reporter_formats_dates():
    report = format_json_report({
        "alerts": [{"first_seen": __import__("datetime").datetime(2026, 12, 11)}]
    })

    parsed = json.loads(report)

    assert parsed["alerts"][0]["first_seen"] == "2026-12-11T00:00:00"


def test_get_reporter_returns_csv_and_html_formatters():
    from src.log_analyzer.reporters import (
        format_csv_report,
        format_html_report
    )

    assert get_reporter("csv") is format_csv_report
    assert get_reporter("html") is format_html_report


def test_csv_reporter_formats_alerts_as_rows():
    import csv
    import io
    from datetime import datetime

    from src.log_analyzer.reporters import format_csv_report

    output = format_csv_report({
        "alerts": [
            {
                "source_ip": "192.168.1.10",
                "alert_type": "brute_force",
                "severity": "high",
                "failed_attempts": 5,
                "evidence": ["e1", "e2"],
                "first_seen": datetime(2026, 12, 11, 10, 21, 10),
                "last_seen": datetime(2026, 12, 11, 10, 21, 30)
            }
        ]
    })

    rows = list(csv.DictReader(io.StringIO(output)))

    assert len(rows) == 1
    assert rows[0]["alert_type"] == "brute_force"
    assert rows[0]["source_ip"] == "192.168.1.10"
    assert rows[0]["failed_attempts"] == "5"
    assert rows[0]["evidence"] == "e1 | e2"
    assert rows[0]["first_seen"] == "2026-12-11 10:21:10"


def test_csv_reporter_without_alerts_returns_header_only():
    import csv
    import io

    from src.log_analyzer.reporters import format_csv_report

    output = format_csv_report({"alerts": []})
    rows = list(csv.DictReader(io.StringIO(output)))

    assert rows == []
    assert "alert_type" in output


def test_html_reporter_contains_sections_and_escapes_content():
    from datetime import datetime

    from src.log_analyzer.reporters import format_html_report

    report = format_html_report({
        "total_lines": 10,
        "total_events": 5,
        "malformed_lines": 1,
        "total_alerts": 1,
        "alerts": [
            {
                "source_ip": "192.168.1.10",
                "alert_type": "xss",
                "severity": "high",
                "evidence": ["<script>alert(1)</script>"],
                "first_seen": datetime(2026, 12, 11, 10, 21, 10),
                "last_seen": datetime(2026, 12, 11, 10, 21, 30)
            }
        ],
        "threats": [],
        "correlations": [],
        "risk_results": []
    })

    assert "<!DOCTYPE html>" in report
    assert "Log Analyzer Report" in report
    assert "xss" in report
    assert "192.168.1.10" in report
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report
    assert "<script>alert(1)</script>" not in report
    assert "No threats identified." in report
    assert "No correlated activity detected." in report
