import sys

from log_analyzer.main import main


def test_cli_saves_report_to_file(tmp_path, monkeypatch, capsys):
    log_file = tmp_path / "sample.log"
    output_file = tmp_path / "report.txt"

    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "log-analyzer",
            str(log_file),
            "--output",
            str(output_file)
        ]
    )

    result = main()

    assert result == 0
    assert output_file.exists()
    assert "LOG ANALYZER REPORT" in output_file.read_text(
        encoding="utf-8"
    )


def test_cli_handles_output_error(tmp_path, monkeypatch):
    log_file = tmp_path / "sample.log"

    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )

    invalid_output = tmp_path / "missing" / "report.txt"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "log-analyzer",
            str(log_file),
            "--output",
            str(invalid_output)
        ]
    )

    result = main()

    assert result == 1


def test_cli_uses_config_file_thresholds(tmp_path, monkeypatch, capsys):
    log_file = tmp_path / "sample.log"
    config_file = tmp_path / "config.json"

    log_file.write_text(
        "\n".join([
            '192.168.1.10 - - [11/Dec/2026:10:21:{:02d}] '
            '"POST /login HTTP/1.1" 401'.format(i * 5)
            for i in range(3)
        ]),
        encoding="utf-8"
    )
    config_file.write_text(
        '{"detectors": {"brute_force": {"threshold": 2}}}',
        encoding="utf-8"
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "log-analyzer",
            str(log_file),
            "--config",
            str(config_file)
        ]
    )

    result = main()
    output = capsys.readouterr().out

    assert result == 0
    assert "brute_force" in output


def test_cli_handles_invalid_config_file(tmp_path, monkeypatch, capsys):
    log_file = tmp_path / "sample.log"
    config_file = tmp_path / "config.json"

    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )
    config_file.write_text("{not valid", encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "log-analyzer",
            str(log_file),
            "--config",
            str(config_file)
        ]
    )

    result = main()

    assert result == 1


def test_cli_verbose_writes_log_file_without_touching_input(
    tmp_path,
    monkeypatch,
    capsys
):
    log_file = tmp_path / "sample.log"
    log_output = tmp_path / "analyzer.log"
    report_file = tmp_path / "report.txt"

    original_content = (
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n'
    )
    log_file.write_text(original_content, encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "log-analyzer",
            str(log_file),
            "--verbose",
            "--log-file",
            str(log_output),
            "--output",
            str(report_file)
        ]
    )

    result = main()

    assert result == 0
    assert "Starting analysis of log file" in log_output.read_text(
        encoding="utf-8"
    )
    assert "Valid Events Found" in report_file.read_text(encoding="utf-8")
    assert log_file.read_text(encoding="utf-8") == original_content


def test_cli_supports_csv_and_html_formats(tmp_path, monkeypatch, capsys):
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        '\n'.join([
            '192.168.1.10 - - [11/Dec/2026:10:21:{:02d}] '
            '"POST /login HTTP/1.1" 401'.format(i * 5)
            for i in range(5)
        ]),
        encoding="utf-8"
    )

    monkeypatch.setattr(
        sys,
        "argv",
        ["log-analyzer", str(log_file), "--format", "csv"]
    )
    assert main() == 0
    csv_output = capsys.readouterr().out

    assert "alert_type" in csv_output
    assert "brute_force" in csv_output

    monkeypatch.setattr(
        sys,
        "argv",
        ["log-analyzer", str(log_file), "--format", "html"]
    )
    assert main() == 0
    html_output = capsys.readouterr().out

    assert "<!DOCTYPE html>" in html_output
    assert "brute_force" in html_output


def _feed_input(monkeypatch, answers):
    answers = list(answers)

    def fake_input(prompt=""):
        if not answers:
            raise EOFError
        return answers.pop(0)

    monkeypatch.setattr("builtins.input", fake_input)


def test_cli_without_arguments_shows_help_and_runs_interactively(
    tmp_path,
    monkeypatch,
    capsys
):
    log_file = tmp_path / "sample.log"
    output_file = tmp_path / "report.json"

    log_file.write_text(
        '\n'.join([
            '192.168.1.10 - - [11/Dec/2026:10:21:{:02d}] '
            '"POST /login HTTP/1.1" 401'.format(i * 5)
            for i in range(5)
        ]),
        encoding="utf-8"
    )

    monkeypatch.setattr(sys, "argv", ["log-analyzer"])
    _feed_input(monkeypatch, [str(log_file), "2", str(output_file)])

    assert main() == 0
    output = capsys.readouterr().out

    assert "usage:" in output
    assert "Interactive mode" in output
    assert "Report saved successfully" in output

    import json
    result = json.loads(output_file.read_text(encoding="utf-8"))
    assert result["total_alerts"] == 1
    assert result["alerts"][0]["alert_type"] == "brute_force"


def test_cli_interactive_mode_exits_on_empty_path(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["log-analyzer"])
    _feed_input(monkeypatch, [""])

    assert main() == 0
    output = capsys.readouterr().out

    assert "usage:" in output
    assert "Report saved successfully" not in output


def test_cli_interactive_mode_rejects_unknown_format(tmp_path, monkeypatch):
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )

    monkeypatch.setattr(sys, "argv", ["log-analyzer"])
    _feed_input(monkeypatch, [str(log_file), "9"])

    assert main() == 1


def test_cli_filters_by_ip_and_min_severity(tmp_path, monkeypatch, capsys):
    log_file = tmp_path / "mixed.log"
    log_file.write_text(
        '\n'.join([
            '192.168.1.10 - - [11/Dec/2026:10:21:10] '
            '"GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200',
            '192.168.1.20 - - [11/Dec/2026:10:21:11] '
            '"GET /search?q=<script>alert(1)</script> HTTP/1.1" 200'
        ]),
        encoding="utf-8"
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "log-analyzer",
            str(log_file),
            "--format",
            "json",
            "--ip",
            "192.168.1.10",
            "--min-severity",
            "high"
        ]
    )

    assert main() == 0
    import json
    result = json.loads(capsys.readouterr().out)

    assert result["total_alerts"] == 1
    assert result["alerts"][0]["source_ip"] == "192.168.1.10"
    assert result["alerts"][0]["alert_type"] == "sql_injection"
    assert all(
        risk["source_ip"] == "192.168.1.10"
        for risk in result["risk_results"]
    )