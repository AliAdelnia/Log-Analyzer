from datetime import datetime, timedelta

from src.log_analyzer.detectors.ssh_auth import (
    detect_ssh_brute_force,
    detect_ssh_successful_login
)


def create_event(ip, seconds, status=401):
    return {
        "source_ip": ip,
        "event_time": datetime(2026, 12, 12, 10, 0, 0)
        + timedelta(seconds=seconds),
        "event_type": "ssh_auth",
        "http_method": None,
        "resource": "/ssh/login",
        "status_code": status,
        "user": "root",
        "user_agent": None,
        "severity": "low"
    }


def test_detect_ssh_brute_force():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20),
        create_event("192.168.1.15", 30),
        create_event("192.168.1.15", 40)
    ]

    alerts = detect_ssh_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "ssh_brute_force"
    assert alerts[0]["source_ip"] == "192.168.1.15"
    assert alerts[0]["failed_attempts"] == 5
    assert alerts[0]["severity"] == "high"


def test_ssh_brute_force_below_threshold():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20),
        create_event("192.168.1.15", 30)
    ]

    alerts = detect_ssh_brute_force(events)

    assert alerts == []


def test_ssh_brute_force_outside_window():
    events = [
        create_event("192.168.1.15", i * 120)
        for i in range(6)
    ]

    alerts = detect_ssh_brute_force(events)

    assert alerts == []


def test_http_events_are_ignored_by_ssh_detectors():
    events = [
        {
            "source_ip": "192.168.1.15",
            "event_time": datetime(2026, 12, 12, 10, 0, 0)
            + timedelta(seconds=i),
            "event_type": "http_request",
            "http_method": "POST",
            "resource": "/login",
            "status_code": 401,
            "severity": "low"
        }
        for i in range(5)
    ]

    assert detect_ssh_brute_force(events) == []
    assert detect_ssh_successful_login(events) == []


def test_detect_ssh_successful_login_after_failures():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20),
        create_event("192.168.1.15", 30, 200)
    ]

    alerts = detect_ssh_successful_login(events)

    assert len(alerts) == 1
    alert = alerts[0]

    assert alert["alert_type"] == "ssh_login_after_failures"
    assert alert["failed_attempts"] == 3
    assert alert["severity"] == "high"


def test_ssh_successful_login_below_threshold():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20, 200)
    ]

    alerts = detect_ssh_successful_login(events)

    assert alerts == []


def test_ssh_old_failures_are_ignored_for_successful_login():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 200),
        create_event("192.168.1.15", 400),
        create_event("192.168.1.15", 500, 200)
    ]

    alerts = detect_ssh_successful_login(events)

    assert alerts == []
