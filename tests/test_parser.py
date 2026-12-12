
from src.log_analyzer.parser import parse_log_line


def test_parse_valid_log():
    line = (
        '192.168.1.15 - - '
        '[11/Dec/2026:10:21:10] '
        '"POST /login HTTP/1.1" 401'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["ip"] == "192.168.1.15"
    assert result["method"] == "POST"
    assert result["path"] == "/login"
    assert result["status"] == 401


def test_parse_invalid_log():
    line = "This is not a valid log"

    result = parse_log_line(line)

    assert result is None


def test_parse_get_request():
    line = (
        '10.0.0.5 - - '
        '[12/Dec/2026:09:30:00] '
        '"GET /dashboard HTTP/1.1" 200'
    )

    result = parse_log_line(line)

    assert result["method"] == "GET"
    assert result["status"] == 200


def test_parse_different_status_codes():
    line = (
        '10.0.0.8 - - '
        '[12/Dec/2026:09:35:00] '
        '"GET /admin HTTP/1.1" 403'
    )

    result = parse_log_line(line)

    assert result["status"] == 403


def test_parse_invalid_timestamp():
    line = (
        '10.0.0.9 - - '
        '[invalid-date] '
        '"POST /login HTTP/1.1" 401'
    )

    result = parse_log_line(line)

    assert result is None
