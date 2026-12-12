
from datetime import datetime, timedelta

from src.log_analyzer.detectors.brute_force import (
    detect_brute_force
)


def create_event(ip, seconds, status=401):
    return {
        "source_ip": ip,
        "event_time": datetime(2026, 12, 12, 10, 0, 0)
        + timedelta(seconds=seconds),
        "event_type": "http_request",
        "http_method": "POST",
        "resource": "/login",
        "status_code": status,
        "severity": "low"
    }


def test_detect_brute_force():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20),
        create_event("192.168.1.15", 30),
        create_event("192.168.1.15", 40)
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "192.168.1.15"
    assert alerts[0]["failed_attempts"] == 5
    assert alerts[0]["severity"] == "high"


def test_no_brute_force_below_threshold():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20)
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 0


def test_successful_login_is_ignored():
    events = [
        create_event("192.168.1.15", 0, 200),
        create_event("192.168.1.15", 10, 200),
        create_event("192.168.1.15", 20, 200),
        create_event("192.168.1.15", 30, 200),
        create_event("192.168.1.15", 40, 200)
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 0


def test_different_ips_are_analyzed_separately():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.20", 20),
        create_event("192.168.1.20", 30)
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 0
