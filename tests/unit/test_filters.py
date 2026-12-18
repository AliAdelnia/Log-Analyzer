from datetime import datetime

import pytest

from src.log_analyzer.filters import filter_report


def make_result():
    alerts = [
        {
            "source_ip": "192.168.1.10",
            "alert_type": "brute_force",
            "severity": "high",
            "first_seen": datetime(2026, 12, 12, 10, 0, 0),
            "last_seen": datetime(2026, 12, 12, 10, 0, 30)
        },
        {
            "source_ip": "192.168.1.10",
            "alert_type": "sql_injection",
            "severity": "high",
            "first_seen": datetime(2026, 12, 12, 10, 1, 0),
            "last_seen": datetime(2026, 12, 12, 10, 1, 0)
        },
        {
            "source_ip": "192.168.1.20",
            "alert_type": "xss",
            "severity": "medium",
            "first_seen": datetime(2026, 12, 12, 10, 2, 0),
            "last_seen": datetime(2026, 12, 12, 10, 2, 0)
        }
    ]

    correlations = [
        {
            "correlation_id": "correlation-1",
            "source_ip": "192.168.1.10",
            "start_time": datetime(2026, 12, 12, 10, 0, 0),
            "end_time": datetime(2026, 12, 12, 10, 1, 0),
            "alert_count": 2,
            "event_count": 1,
            "alert_types": ["brute_force", "sql_injection"],
            "attack_stages": ["credential_access", "exploitation"],
            "is_multi_stage": True,
            "severity": "high",
            "risk_score": 100,
            "timeline": [
                {
                    "timestamp": datetime(2026, 12, 12, 10, 0, 0),
                    "kind": "alert",
                    "stage": "credential_access",
                    "alert_type": "brute_force",
                    "severity": "high"
                },
                {
                    "timestamp": datetime(2026, 12, 12, 10, 0, 10),
                    "kind": "event",
                    "event_type": "http_request",
                    "status_code": 401
                },
                {
                    "timestamp": datetime(2026, 12, 12, 10, 1, 0),
                    "kind": "alert",
                    "stage": "exploitation",
                    "alert_type": "sql_injection",
                    "severity": "high"
                }
            ]
        },
        {
            "correlation_id": "correlation-2",
            "source_ip": "192.168.1.20",
            "start_time": datetime(2026, 12, 12, 10, 2, 0),
            "end_time": datetime(2026, 12, 12, 10, 2, 0),
            "alert_count": 1,
            "event_count": 0,
            "alert_types": ["xss"],
            "attack_stages": ["exploitation"],
            "is_multi_stage": False,
            "severity": "medium",
            "risk_score": 40,
            "timeline": [
                {
                    "timestamp": datetime(2026, 12, 12, 10, 2, 0),
                    "kind": "alert",
                    "stage": "exploitation",
                    "alert_type": "xss",
                    "severity": "medium"
                }
            ]
        }
    ]

    return {
        "total_lines": 10,
        "total_events": 10,
        "malformed_lines": 0,
        "total_alerts": len(alerts),
        "alerts": alerts,
        "risk_results": [],
        "threats": [],
        "total_correlations": len(correlations),
        "correlations": correlations
    }


def test_filter_by_source_ip_keeps_related_sections():
    result = filter_report(make_result(), source_ips=["192.168.1.10"])

    assert result["total_alerts"] == 2
    assert all(
        alert["source_ip"] == "192.168.1.10"
        for alert in result["alerts"]
    )
    assert [risk["source_ip"] for risk in result["risk_results"]] == [
        "192.168.1.10"
    ]
    assert [threat["source_ip"] for threat in result["threats"]] == [
        "192.168.1.10"
    ]
    assert result["total_correlations"] == 1
    assert result["correlations"][0]["source_ip"] == "192.168.1.10"


def test_filter_by_alert_type_keeps_matching_correlation_alert():
    result = filter_report(
        make_result(),
        alert_types=["sql_injection"]
    )

    assert result["total_alerts"] == 1
    assert result["alerts"][0]["alert_type"] == "sql_injection"
    assert len(result["correlations"]) == 1

    chain = result["correlations"][0]
    assert chain["alert_count"] == 1
    assert chain["alert_types"] == ["sql_injection"]
    assert chain["attack_stages"] == ["exploitation"]
    assert chain["is_multi_stage"] is False


def test_filter_by_min_severity_removes_medium_alerts():
    result = filter_report(make_result(), min_severity="high")

    assert result["total_alerts"] == 2
    assert all(
        alert["severity"] == "high"
        for alert in result["alerts"]
    )
    assert len(result["correlations"]) == 1
    assert result["correlations"][0]["source_ip"] == "192.168.1.10"


def test_filter_drops_correlation_without_matching_alerts():
    result = filter_report(
        make_result(),
        alert_types=["brute_force"],
        source_ips=["192.168.1.10"]
    )

    assert result["total_correlations"] == 1
    chain = result["correlations"][0]
    assert chain["alert_types"] == ["brute_force"]
    assert chain["attack_stages"] == ["credential_access"]
    assert any(
        item["kind"] == "event" for item in chain["timeline"]
    )


def test_filter_does_not_modify_original_result():
    original = make_result()

    filter_report(original, source_ips=["192.168.1.10"])

    assert original["total_alerts"] == 3
    assert len(original["alerts"]) == 3
    assert original["total_correlations"] == 2


def test_filter_rejects_unknown_severity():
    with pytest.raises(ValueError):
        filter_report(make_result(), min_severity="extreme")
