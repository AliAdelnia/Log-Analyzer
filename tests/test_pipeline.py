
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
