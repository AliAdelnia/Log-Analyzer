import json
from datetime import datetime

from src.log_analyzer.reporter import (
    format_text_report,
    format_json_report
)


def sample_result():
    return {
        "total_events": 5,
        "malformed_lines": 0,
        "total_alerts": 1,
        "alerts": [
            {
                "source_ip": "192.168.1.10",
                "alert_type": "brute_force",
                "failed_attempts": 5,
                "first_seen": datetime(2026, 12, 11, 10, 21, 10),
                "last_seen": datetime(2026, 12, 11, 10, 21, 30),
                "severity": "high"
            }
        ],
        "risk_results": [
            {
                "source_ip": "192.168.1.10",
                "risk_score": 40,
                "risk_level": "medium",
                "triggered_alerts": ["brute_force"],
                "recommendation": "Increase monitoring."
            }
        ]
    }


def test_text_report_contains_alert_details():
    result = sample_result()

    report = format_text_report(result)

    assert "192.168.1.10" in report
    assert "brute_force" in report
    assert "Failed Attempts: 5" in report
    assert "Risk Score     : 40/100" in report


def test_json_report_contains_all_alert_fields():
    result = sample_result()

    report = format_json_report(result)
    parsed_report = json.loads(report)

    alert = parsed_report["alerts"][0]

    assert alert["alert_type"] == "brute_force"
    assert alert["source_ip"] == "192.168.1.10"
    assert alert["last_seen"] == "2026-12-11T10:21:30"


def test_json_report_is_valid_json():
    result = sample_result()

    report = format_json_report(result)

    parsed_report = json.loads(report)

    assert parsed_report["total_events"] == 5
    assert parsed_report["total_alerts"] == 1


def test_text_report_contains_threat_section():
    result = sample_result()
    result["threats"] = [
        {
            "source_ip": "192.168.1.10",
            "threat_type": "credential_attack",
            "severity": "medium",
            "risk_score": 40,
            "alert_count": 1,
            "alert_types": ["brute_force"],
            "evidence": ["2026-12-11 10:21:10 POST /login -> 401"],
            "first_seen": datetime(2026, 12, 11, 10, 21, 10),
            "last_seen": datetime(2026, 12, 11, 10, 21, 30)
        }
    ]

    report = format_text_report(result)

    assert "THREAT ANALYSIS" in report
    assert "Threat Type    : credential_attack" in report
    assert "Alert Types    : brute_force" in report
    assert "evidence" not in report.lower() or "Evidence" in report


def test_text_report_threat_section_without_threats():
    result = sample_result()

    report = format_text_report(result)

    assert "No threats identified." in report


def test_text_report_handles_distributed_alert():
    result = sample_result()
    result["alerts"] = [
        {
            "alert_type": "distributed_brute_force",
            "source_ips": ["192.168.1.10", "192.168.1.11"],
            "unique_ip_count": 2,
            "failed_attempts": 20,
            "severity": "high",
            "first_seen": datetime(2026, 12, 11, 10, 21, 10),
            "last_seen": datetime(2026, 12, 11, 10, 22, 30)
        }
    ]

    report = format_text_report(result)

    assert "Source IPs     : 192.168.1.10, 192.168.1.11" in report
    assert "Unique IPs     : 2" in report
    assert "Failed Attempts: 20" in report


def test_text_report_contains_correlation_timeline():
    result = sample_result()
    result["correlations"] = [
        {
            "correlation_id": "correlation-1",
            "source_ip": "192.168.1.10",
            "start_time": datetime(2026, 12, 11, 10, 21, 10),
            "end_time": datetime(2026, 12, 11, 10, 21, 40),
            "duration_seconds": 30,
            "alert_count": 2,
            "event_count": 1,
            "alert_types": ["brute_force", "sql_injection"],
            "attack_stages": ["credential_access", "exploitation"],
            "is_multi_stage": True,
            "severity": "high",
            "risk_score": 100,
            "timeline": [
                {
                    "timestamp": datetime(2026, 12, 11, 10, 21, 10),
                    "kind": "alert",
                    "stage": "credential_access",
                    "alert_type": "brute_force",
                    "severity": "high",
                    "description": "brute_force alert"
                },
                {
                    "timestamp": datetime(2026, 12, 11, 10, 21, 20),
                    "kind": "event",
                    "event_type": "http_request",
                    "status_code": 401,
                    "description": "2026-12-11 10:21:20 POST /login -> 401"
                }
            ]
        }
    ]

    report = format_text_report(result)

    assert "ATTACK CORRELATION" in report
    assert "Multi Stage    : Yes" in report
    assert "credential_access -> exploitation" in report
    assert "Timeline:" in report
    assert "[ALERT]" in report
    assert "[EVENT]" in report
    assert "POST /login -> 401" in report


def test_text_report_correlation_section_without_correlations():
    result = sample_result()

    report = format_text_report(result)

    assert "No correlated activity detected." in report
