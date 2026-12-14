
from src.log_analyzer.pipeline import analyze_log_file


def test_pipeline_detects_brute_force(tmp_path):
    log_file = tmp_path / "sample.log"

    log_file.write_text(
        "\n".join([
            '192.168.1.10 - - [11/Dec/2026:10:21:10] "POST /login HTTP/1.1" 401',
            '192.168.1.10 - - [11/Dec/2026:10:21:15] "POST /login HTTP/1.1" 401',
            '192.168.1.10 - - [11/Dec/2026:10:21:20] "POST /login HTTP/1.1" 401',
            '192.168.1.10 - - [11/Dec/2026:10:21:25] "POST /login HTTP/1.1" 401',
            '192.168.1.10 - - [11/Dec/2026:10:21:30] "POST /login HTTP/1.1" 401'
        ]),
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_events"] == 5
    assert result["malformed_lines"] == 0
    assert result["total_alerts"] == 1
    assert result["alerts"][0]["alert_type"] == "brute_force"
    assert result["risk_results"][0]["risk_score"] == 40


def test_pipeline_counts_malformed_lines(tmp_path):
    log_file = tmp_path / "invalid.log"

    log_file.write_text(
        "This is an invalid log line",
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_events"] == 0
    assert result["malformed_lines"] == 1
    assert result["total_alerts"] == 0
    assert result["risk_results"] == []


def test_pipeline_handles_invalid_utf8_bytes(tmp_path):
    log_file = tmp_path / "invalid_encoding.log"

    valid_line = (
        b'192.168.1.10 - - '
        b'[11/Dec/2026:10:21:10] '
        b'"GET /home HTTP/1.1" 200\n'
    )

    invalid_line = b'\xff\xfe\xfa\n'

    log_file.write_bytes(valid_line + invalid_line)

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 2
    assert result["total_events"] == 1
    assert result["malformed_lines"] == 1


def test_pipeline_counts_total_lines(tmp_path):
    log_file = tmp_path / "line_count.log"

    log_file.write_text(
        "\n".join([
            '192.168.1.10 - - [11/Dec/2026:10:21:10] "GET /home HTTP/1.1" 200',
            'Invalid log line',
            '192.168.1.20 - - [11/Dec/2026:10:21:20] "GET /admin HTTP/1.1" 404'
        ]),
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 3
    assert result["total_events"] == 2
    assert result["malformed_lines"] == 1


def test_pipeline_detects_empty_file(tmp_path):
    log_file = tmp_path / "empty.log"
    log_file.write_text("", encoding="utf-8")

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 0
    assert result["total_events"] == 0
    assert result["malformed_lines"] == 0
    assert result["malformed_percentage"] == 0.0
    assert result["empty_file"] is True
    assert result["no_valid_events"] is True


def test_pipeline_detects_no_valid_events(tmp_path):
    log_file = tmp_path / "invalid.log"
    log_file.write_text(
        "Invalid line 1\nInvalid line 2",
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 2
    assert result["total_events"] == 0
    assert result["malformed_lines"] == 2
    assert result["malformed_percentage"] == 100.0
    assert result["empty_file"] is False
    assert result["no_valid_events"] is True


def test_pipeline_calculates_malformed_percentage(tmp_path):
    log_file = tmp_path / "mixed.log"

    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] "GET /home HTTP/1.1" 200\n'
        'Invalid log line\n'
        '192.168.1.20 - - [11/Dec/2026:10:21:20] "GET /admin HTTP/1.1" 404',
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 3
    assert result["total_events"] == 2
    assert result["malformed_lines"] == 1
    assert result["malformed_percentage"] == 33.33
    assert result["empty_file"] is False
    assert result["no_valid_events"] is False
