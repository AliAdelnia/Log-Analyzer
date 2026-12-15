
from datetime import datetime, timedelta

from src.log_analyzer.detectors.successful_login import (
    detect_successful_login_after_failures
)


def create_event(ip, seconds, status=401, method="POST", resource="/login"):
    return {
        "source_ip": ip,
        "event_time": datetime(2026, 12, 12, 10, 0, 0)
        + timedelta(seconds=seconds),
        "event_type": "http_request",
        "http_method": method,
        "resource": resource,
        "status_code": status,
        "severity": "low"
    }


def test_detect_successful_login_after_failures():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20),
        create_event("192.168.1.15", 30, 200)
    ]

    alerts = detect_successful_login_after_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "192.168.1.15"
    assert alerts[0]["failed_attempts"] == 3
    assert alerts[0]["alert_type"] == "successful_login_after_failures"
    assert alerts[0]["severity"] == "high"


def test_no_alert_below_threshold():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20, 200)
    ]

    alerts = detect_successful_login_after_failures(events)

    assert len(alerts) == 0


def test_success_from_different_ip_does_not_trigger_alert():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20),
        create_event("192.168.1.20", 30, 200)
    ]

    alerts = detect_successful_login_after_failures(events)

    assert len(alerts) == 0


def test_old_failures_are_ignored():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 100),
        create_event("192.168.1.15", 200),
        create_event("192.168.1.15", 301, 200)
    ]

    alerts = detect_successful_login_after_failures(events)

    assert len(alerts) == 0


def test_get_request_is_ignored():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20),
        create_event(
            "192.168.1.15",
            30,
            200,
            method="GET"
        )
    ]

    alerts = detect_successful_login_after_failures(events)

    assert len(alerts) == 0


def test_events_are_sorted_before_analysis():
    events = [
        create_event("192.168.1.15", 30, 200),
        create_event("192.168.1.15", 20),
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10)
    ]

    alerts = detect_successful_login_after_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 3
