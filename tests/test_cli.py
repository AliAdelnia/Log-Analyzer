import sys

from src.log_analyzer.main import main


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