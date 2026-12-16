from datetime import datetime, timedelta

from src.log_analyzer.ip_policy import (
    ip_in_list,
    filter_events_by_allowlist,
    detect_blocklisted_activity
)


def create_event(ip, seconds, status=200, resource="/home"):
    return {
        "source_ip": ip,
        "event_time": datetime(2026, 12, 12, 10, 0, 0)
        + timedelta(seconds=seconds),
        "event_type": "http_request",
        "http_method": "GET",
        "resource": resource,
        "status_code": status,
        "severity": "low"
    }


def test_exact_ip_match():
    assert ip_in_list("192.168.1.15", ["192.168.1.15"]) is True
    assert ip_in_list("192.168.1.16", ["192.168.1.15"]) is False


def test_cidr_range_match():
    assert ip_in_list("10.0.0.25", ["10.0.0.0/24"]) is True
    assert ip_in_list("10.0.1.25", ["10.0.0.0/24"]) is False


def test_invalid_entries_are_ignored():
    assert ip_in_list("192.168.1.15", ["not-an-ip"]) is False
    assert ip_in_list("192.168.1.15", ["not-an-ip", "192.168.1.15"]) is True
    assert ip_in_list(None, ["192.168.1.15"]) is False


def test_allowlist_filters_events():
    events = [
        create_event("192.168.1.10", 0),
        create_event("10.0.0.5", 1),
        create_event("192.168.1.11", 2)
    ]

    kept, skipped = filter_events_by_allowlist(events, ["10.0.0.0/24"])

    assert skipped == 1
    assert [event["source_ip"] for event in kept] == [
        "192.168.1.10",
        "192.168.1.11"
    ]


def test_empty_allowlist_keeps_all_events():
    events = [create_event("192.168.1.10", 0)]

    kept, skipped = filter_events_by_allowlist(events, [])

    assert kept == events
    assert skipped == 0


def test_blocklist_creates_one_alert_per_ip():
    events = [
        create_event("192.168.1.10", 0),
        create_event("192.168.1.10", 5),
        create_event("192.168.1.11", 10)
    ]

    alerts = detect_blocklisted_activity(events, ["192.168.1.10"])

    assert len(alerts) == 1
    alert = alerts[0]

    assert alert["source_ip"] == "192.168.1.10"
    assert alert["alert_type"] == "blocklisted_ip_activity"
    assert alert["event_count"] == 2
    assert alert["severity"] == "high"
    assert len(alert["evidence"]) == 2
    assert alert["first_seen"] == datetime(2026, 12, 12, 10, 0, 0)
    assert alert["last_seen"] == datetime(2026, 12, 12, 10, 0, 5)


def test_blocklist_supports_cidr():
    events = [
        create_event("10.1.2.3", 0),
        create_event("192.168.1.10", 1)
    ]

    alerts = detect_blocklisted_activity(events, ["10.1.0.0/16"])

    assert [alert["source_ip"] for alert in alerts] == ["10.1.2.3"]
