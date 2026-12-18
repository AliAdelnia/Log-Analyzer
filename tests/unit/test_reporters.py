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
