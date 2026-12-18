import json
import sys
from pathlib import Path

from src.log_analyzer.main import main
from src.log_analyzer.pipeline import analyze_log_file


PROJECT_ROOT = Path(__file__).resolve().parents[2]
ATTACK_LOG = PROJECT_ROOT / "datasets" / "attack.log"
NORMAL_LOG = PROJECT_ROOT / "datasets" / "normal.log"


def test_cli_end_to_end_json_report_on_attack_dataset(
    monkeypatch,
    capsys
):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "log-analyzer",
            str(ATTACK_LOG),
            "--format",
            "json"
        ]
    )

    assert main() == 0
    result = json.loads(capsys.readouterr().out)

    assert result["total_alerts"] == 10
    alert_types = {alert["alert_type"] for alert in result["alerts"]}
    assert alert_types == {
        "brute_force",
        "successful_login_after_failures",
        "possible_path_scanning",
        "sql_injection",
        "xss",
        "path_traversal",
        "suspicious_user_agent",
        "ssh_brute_force",
        "ssh_login_after_failures",
        "distributed_brute_force"
    }

    multi_stage = [
        chain for chain in result["correlations"]
        if chain["is_multi_stage"]
    ]
    assert len(multi_stage) == 3
    assert result["total_correlations"] == 8


def test_cli_end_to_end_html_report_escapes_payload(
    tmp_path,
    monkeypatch,
    capsys
):
    report_file = tmp_path / "report.html"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "log-analyzer",
            str(ATTACK_LOG),
            "--format",
            "html",
            "--output",
            str(report_file)
        ]
    )

    assert main() == 0
    html_report = report_file.read_text(encoding="utf-8")

    assert "<!DOCTYPE html>" in html_report
    assert "Attack Correlation" in html_report
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_report
    assert "<script>alert(1)</script>" not in html_report


def test_allowlist_integration_removes_trusted_ip_attacks():
    result = analyze_log_file(
        str(ATTACK_LOG),
        allowlist=["203.0.113.20"]
    )

    assert result["allowlisted_events"] == 4
    assert all(
        alert.get("source_ip") != "203.0.113.20"
        for alert in result["alerts"]
    )
    assert result["total_alerts"] == 6


def test_normal_dataset_produces_no_alerts():
    result = analyze_log_file(str(NORMAL_LOG))

    assert result["total_lines"] == 15
    assert result["total_events"] == 15
    assert result["malformed_lines"] == 0
    assert result["total_alerts"] == 0
    assert result["correlations"] == []
