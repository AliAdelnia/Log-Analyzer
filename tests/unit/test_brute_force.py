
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

def test_detect_multiple_brute_force_bursts():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20),
        create_event("192.168.1.15", 30),
        create_event("192.168.1.15", 40),

        create_event("192.168.1.15", 600),
        create_event("192.168.1.15", 610),
        create_event("192.168.1.15", 620),
        create_event("192.168.1.15", 630),
        create_event("192.168.1.15", 640),
        create_event("192.168.1.15", 650),

        create_event("192.168.1.15", 1800),
        create_event("192.168.1.15", 1810),
        create_event("192.168.1.15", 1820),
        create_event("192.168.1.15", 1830),
        create_event("192.168.1.15", 1840),
        create_event("192.168.1.15", 1850),
        create_event("192.168.1.15", 1860),
        create_event("192.168.1.15", 1870)
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 3
    assert alerts[0]["failed_attempts"] == 5
    assert alerts[1]["failed_attempts"] == 6
    assert alerts[2]["failed_attempts"] == 8


def test_attempts_within_gap_limit_belong_to_same_burst():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 10),
        create_event("192.168.1.15", 20),
        create_event("192.168.1.15", 30),
        create_event("192.168.1.15", 40),
        create_event("192.168.1.15", 70),
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 6

def test_attempts_exactly_at_gap_boundary_belong_to_same_burst():
    events = [
        create_event("192.168.1.15", 0),
        create_event("192.168.1.15", 60),
        create_event("192.168.1.15", 120),
        create_event("192.168.1.15", 180),
        create_event("192.168.1.15", 240),
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 5