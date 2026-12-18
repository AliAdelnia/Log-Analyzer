from datetime import datetime

from src.log_analyzer.models import Alert, Event, Report


def test_event_round_trip():
    event = Event(
        source_ip="192.168.1.10",
        event_time=datetime(2026, 12, 11, 10, 21, 10),
        event_type="http_request",
        http_method="GET",
        resource="/home",
        status_code=200
    )

    data = event.to_dict()

    assert Event.from_dict(data) == event
    assert data["source_ip"] == "192.168.1.10"
    assert data["status_code"] == 200


def test_alert_keeps_detector_specific_fields():
    alert_data = {
        "source_ip": "192.168.1.10",
        "alert_type": "brute_force",
        "failed_attempts": 5,
        "evidence": ["event A"],
        "first_seen": datetime(2026, 12, 11, 10, 21, 10),
        "last_seen": datetime(2026, 12, 11, 10, 21, 30),
        "severity": "high"
    }

    alert = Alert.from_dict(alert_data)

    assert alert.alert_type == "brute_force"
    assert alert.extra["failed_attempts"] == 5
    assert alert.to_dict() == alert_data


def test_alert_keeps_distributed_source_ips():
    alert_data = {
        "alert_type": "distributed_brute_force",
        "source_ips": ["192.168.1.10", "192.168.1.11"],
        "unique_ip_count": 2,
        "severity": "high"
    }

    alert = Alert.from_dict(alert_data)
    data = alert.to_dict()

    assert data["source_ips"] == ["192.168.1.10", "192.168.1.11"]
    assert data["unique_ip_count"] == 2
    assert "source_ip" not in data


def test_report_round_trip_preserves_all_fields():
    result = {
        "total_lines": 3,
        "total_events": 2,
        "malformed_lines": 1,
        "malformed_percentage": 33.33,
        "empty_file": False,
        "no_valid_events": False,
        "allowlisted_events": 0,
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
        ],
        "threats": []
    }

    report = Report.from_dict(result)

    assert isinstance(report.alerts[0], Alert)
    assert report.total_events == 2
    assert report.to_dict() == result


def test_report_from_dict_uses_defaults():
    report = Report.from_dict({})

    assert report.total_lines == 0
    assert report.alerts == []
    assert report.empty_file is False
    assert report.to_dict()["total_alerts"] == 0
