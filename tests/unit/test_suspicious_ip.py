
from datetime import datetime, timedelta

from src.log_analyzer.detectors.suspicious_ip import (
    detect_suspicious_ip
)


def create_event(ip, seconds, status=200):
    return {
        "source_ip": ip,
        "event_time": datetime(2026, 12, 12, 10, 0, 0)
        + timedelta(seconds=seconds),
        "event_type": "http_request",
        "http_method": "GET",
        "resource": "/test",
        "status_code": status,
        "severity": "low"
    }


def test_detect_three_suspicious_behaviors():
    events = []

    # 80 successful requests
    for i in range(80):
        events.append(create_event("192.168.1.15", i % 60, 200))

    # 20 not found responses
    for i in range(20):
        events.append(create_event("192.168.1.15", i % 60, 404))

    # 20 forbidden responses
    for i in range(20):
        events.append(create_event("192.168.1.15", i % 60, 403))

    alerts = detect_suspicious_ip(events)

    assert len(alerts) == 3

    alert_types = {
        alert["alert_type"] for alert in alerts
    }

    assert "high_request_rate" in alert_types
    assert "possible_path_scanning" in alert_types
    assert "excessive_forbidden_requests" in alert_types


def test_no_suspicious_activity():
    events = [
        create_event("192.168.1.15", 0, 200),
        create_event("192.168.1.15", 10, 200),
        create_event("192.168.1.15", 20, 404),
        create_event("192.168.1.15", 30, 403)
    ]

    alerts = detect_suspicious_ip(events)

    assert len(alerts) == 0


def test_different_ips_are_analyzed_separately():
    events = []

    for i in range(60):
        events.append(create_event("192.168.1.15", i % 60, 200))
        events.append(create_event("192.168.1.20", i % 60, 200))

    alerts = detect_suspicious_ip(events)

    assert len(alerts) == 0


def test_events_outside_time_window():
    events = []

    for i in range(10):
        events.append(create_event("192.168.1.15", i * 120, 404))

    alerts = detect_suspicious_ip(events)

    assert len(alerts) == 0
