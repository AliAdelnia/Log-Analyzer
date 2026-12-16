
from datetime import datetime, timedelta

from src.log_analyzer.detectors.distributed_attack import (detect_distributed_attack)


def create_event(ip, seconds, status=401, method="POST",resource="/login"):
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


def test_detect_distributed_brute_force():
    events = []

    for i in range(20):
        ip = [
            "192.168.1.10",
            "192.168.1.11",
            "192.168.1.12"
        ][i % 3]

        events.append(create_event(ip, i * 5))

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert["alert_type"] == "distributed_brute_force"
    assert alert["failed_attempts"] == 20
    assert alert["unique_ip_count"] == 3
    assert len(alert["source_ips"]) == 3
    assert alert["severity"] == "high"


def test_two_ips_do_not_trigger_distributed_attack():
    events = []

    for i in range(20):
        ip = "192.168.1.10" if i % 2 == 0 else "192.168.1.11"
        events.append(create_event(ip, i * 5))

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 0


def test_below_attempt_threshold_does_not_trigger():
    events = []

    for i in range(19):
        ip = [
            "192.168.1.10",
            "192.168.1.11",
            "192.168.1.12"
        ][i % 3]

        events.append(create_event(ip, i * 5))

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 0


def test_events_outside_time_window_do_not_trigger():
    events = []

    for i in range(20):
        ip = [
            "192.168.1.10",
            "192.168.1.11",
            "192.168.1.12"
        ][i % 3]

        events.append(create_event(ip, i * 20))

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 0


def test_get_requests_are_ignored():
    events = [
        create_event(
            "192.168.1.10",
            i,
            method="GET"
        )
        for i in range(20)
    ]

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 0


def test_other_resources_are_ignored():
    events = [
        create_event(
            "192.168.1.10",
            i,
            resource="/admin"
        )
        for i in range(20)
    ]

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 0


def test_unsorted_events_are_analyzed_correctly():
    events = []

    for i in reversed(range(20)):
        ip = [
            "192.168.1.10",
            "192.168.1.11",
            "192.168.1.12"
        ][i % 3]

        events.append(create_event(ip, i * 5))

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 20


def _distributed_attack_events(start_seconds, count=20):
    ips = [
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.12"
    ]

    return [
        create_event(ips[i % 3], start_seconds + i * 5)
        for i in range(count)
    ]


def test_multiple_independent_attacks_are_detected():
    events = (
        _distributed_attack_events(0)
        + _distributed_attack_events(3600)
    )
    events.sort(key=lambda event: event["event_time"])

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 2
    assert alerts[0]["failed_attempts"] == 20
    assert alerts[1]["failed_attempts"] == 20
    assert alerts[0]["first_seen"] == datetime(2026, 12, 12, 10, 0, 0)
    assert alerts[1]["first_seen"] == datetime(2026, 12, 12, 11, 0, 0)


def test_duplicate_alerts_are_not_generated_for_same_window():
    events = _distributed_attack_events(0)

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 1
    assert alerts[0]["source_ips"] == [
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.12"
    ]


def test_attack_after_failed_window_is_still_detected():
    # One attempt from only two IPs does not trigger.
    # A later full attack must still be reported.
    events = [
        create_event("192.168.1.10", 0),
        create_event("192.168.1.11", 1)
    ] + _distributed_attack_events(100)
    events.sort(key=lambda event: event["event_time"])

    alerts = detect_distributed_attack(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 20
