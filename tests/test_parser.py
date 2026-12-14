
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

    assert result is not None
    assert result["status"] == 403


def test_parse_invalid_timestamp():
    line = (
        '10.0.0.9 - - '
        '[invalid-date] '
        '"POST /login HTTP/1.1" 401'
    )

    result = parse_log_line(line)

    assert result is None


def test_parse_apache_common_log():
    line = (
        '127.0.0.1 - frank '
        '[10/Oct/2000:13:55:36 -0700] '
        '"GET /apache_pb.gif HTTP/1.0" 200 2326'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["ip"] == "127.0.0.1"
    assert result["method"] == "GET"
    assert result["path"] == "/apache_pb.gif"
    assert result["status"] == 200
    assert result["response_size"] == 2326


def test_parse_apache_combined_log():
    line = (
        '127.0.0.1 - frank '
        '[10/Oct/2000:13:55:36 -0700] '
        '"GET /apache_pb.gif HTTP/1.0" 200 2326 '
        '"http://example.com/start.html" '
        '"Mozilla/5.0"'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["referer"] == "http://example.com/start.html"
    assert result["user_agent"] == "Mozilla/5.0"
    assert result["response_size"] == 2326


def test_parse_valid_ipv6():
    line = (
        '2001:db8::1 - - '
        '[11/Dec/2026:10:21:10 +0000] '
        '"GET / HTTP/1.1" 200'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["ip"] == "2001:db8::1"



def test_parse_invalid_ip():
    line = (
        '999.999.999.999 - - '
        '[11/Dec/2026:10:21:10 +0000] '
        '"GET / HTTP/1.1" 200'
    )

    result = parse_log_line(line)

    assert result is None


def test_parse_http2_request():
    line = (
        '192.168.1.10 - - '
        '[11/Dec/2026:10:21:10 +0000] '
        '"GET /dashboard HTTP/2.0" 200'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["method"] == "GET"
    assert result["path"] == "/dashboard"
    assert result["protocol"] == "HTTP/2.0"



def test_parse_incomplete_request():
    line = (
        '192.168.1.10 - - '
        '[11/Dec/2026:10:21:10 +0000] '
        '"-" 400'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["status"] == 400
    assert result["method"] is None
    assert result["path"] is None
    assert result["protocol"] is None



def test_parse_log_with_trailing_garbage():
    line = (
        '192.168.1.10 - - '
        '[11/Dec/2026:10:21:10 +0000] '
        '"GET / HTTP/1.1" 200 '
        'UNEXPECTED_DATA'
    )

    result = parse_log_line(line)

    assert result is None

def test_parse_invalid_status_code():
    line = (
        '192.168.1.10 - - '
        '[11/Dec/2026:10:21:10 +0000] '
        '"GET / HTTP/1.1" 999'
    )

    result = parse_log_line(line)

    assert result is None


def test_parse_malformed_request():
    line = (
        '192.168.1.10 - - '
        '[11/Dec/2026:10:21:10 +0000] '
        '"BROKEN" 400'
    )

    result = parse_log_line(line)

    assert result is None


def test_parse_timestamp_with_timezone():
    line = (
        '192.168.1.10 - - '
        '[11/Dec/2026:10:21:10 +0330] '
        '"GET / HTTP/1.1" 200'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["timestamp"].utcoffset().total_seconds() == 12600


def test_parse_unknown_response_size():
    line = (
        '192.168.1.10 - frank '
        '[11/Dec/2026:10:21:10 +0330] '
        '"GET / HTTP/1.1" 200 -'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["response_size"] is None


def test_parse_invalid_http_method():
    line = (
        '192.168.1.10 - - '
        '[11/Dec/2026:10:21:10 +0330] '
        '"123 /admin HTTP/1.1" 200'
    )

    result = parse_log_line(line)

    assert result is None


def test_parse_empty_request_path():
    line = (
        '192.168.1.10 - - '
        '[11/Dec/2026:10:21:10 +0330] '
        '"GET  HTTP/1.1" 200'
    )

    result = parse_log_line(line)

    assert result is None


def test_parse_options_asterisk_request():
    line = (
        '192.168.1.10 - - '
        '[11/Dec/2026:10:21:10 +0330] '
        '"OPTIONS * HTTP/1.1" 200'
    )

    result = parse_log_line(line)

    assert result is not None
    assert result["method"] == "OPTIONS"
    assert result["path"] == "*"
    assert result["protocol"] == "HTTP/1.1"
