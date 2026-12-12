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