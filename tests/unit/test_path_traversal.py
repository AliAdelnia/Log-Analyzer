from datetime import datetime, timedelta

from src.log_analyzer.detectors.path_traversal import detect_path_traversal


def create_event(ip, seconds, resource):
    return {
        "source_ip": ip,
        "event_time": datetime(2026, 12, 12, 10, 0, 0)
        + timedelta(seconds=seconds),
        "event_type": "http_request",
        "http_method": "GET",
        "resource": resource,
        "status_code": 200,
        "severity": "low"
    }


def test_detect_dot_dot_slash_traversal():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "/download?file=../../etc/passwd"
        )
    ]

    alerts = detect_path_traversal(events)

    assert len(alerts) == 1
    alert = alerts[0]

    assert alert["source_ip"] == "192.168.1.15"
    assert alert["alert_type"] == "path_traversal"
    assert alert["severity"] == "high"
    assert alert["event_count"] == 1


def test_detect_encoded_traversal():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "/download?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd"
        )
    ]

    alerts = detect_path_traversal(events)

    assert len(alerts) == 1


def test_detect_plus_encoded_traversal():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "/download?file=..+..%2f..%2fetc%2fpasswd"
        )
    ]

    alerts = detect_path_traversal(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "path_traversal"


def test_detect_sensitive_file_access():
    events = [
        create_event("192.168.1.15", 0, "/etc/passwd"),
        create_event("192.168.1.15", 5, "/windows/win.ini")
    ]

    alerts = detect_path_traversal(events)

    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 2


def test_normal_requests_are_not_flagged():
    events = [
        create_event("192.168.1.15", 0, "/docs/guide.pdf"),
        create_event("192.168.1.15", 1, "/api/v1/items?limit=10"),
        create_event("192.168.1.15", 2, "/files/report..final.pdf")
    ]

    alerts = detect_path_traversal(events)

    assert alerts == []
