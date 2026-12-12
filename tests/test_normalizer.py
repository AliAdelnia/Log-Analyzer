
from src.log_analyzer.parser import parse_log_line
from src.log_analyzer.normalizer import normalize_event


def test_normalize_valid_event():
    line = (
        '192.168.1.15 - - '
        '[11/Dec/2026:10:21:10] '
        '"POST /login HTTP/1.1" 401'
    )

    parsed = parse_log_line(line)
    result = normalize_event(parsed)

    assert result["source_ip"] == "192.168.1.15"
    assert result["event_type"] == "http_request"
    assert result["http_method"] == "POST"
    assert result["status_code"] == 401
    assert result["severity"] == "low"


def test_normalize_none():
    result = normalize_event(None)

    assert result is None
