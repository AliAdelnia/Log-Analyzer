from datetime import datetime, timedelta

from src.log_analyzer.detectors.xss import detect_xss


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


def test_detect_script_tag_xss():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "/search?q=<script>alert(document.cookie)</script>"
        )
    ]

    alerts = detect_xss(events)

    assert len(alerts) == 1
    alert = alerts[0]

    assert alert["source_ip"] == "192.168.1.15"
    assert alert["alert_type"] == "xss"
    assert alert["severity"] == "medium"
    assert alert["event_count"] == 1


def test_detect_encoded_xss():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
        )
    ]

    alerts = detect_xss(events)

    assert len(alerts) == 1


def test_detect_plus_encoded_xss():
    events = [
        create_event("192.168.1.15", 0, "/search?q=alert+(1)"),
        create_event(
            "192.168.1.15",
            1,
            "/search?q=%3Cscript%3Ealert+(document.cookie)%3C/script%3E"
        )
    ]

    alerts = detect_xss(events)

    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 2


def test_detect_event_handler_and_javascript_uri():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "/profile?name=<img src=x onerror=alert(1)>"
        ),
        create_event(
            "192.168.1.15",
            5,
            "/redirect?url=javascript:alert(1)"
        )
    ]

    alerts = detect_xss(events)

    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 2


def test_normal_requests_are_not_flagged():
    events = [
        create_event("192.168.1.15", 0, "/images/logo.svg"),
        create_event("192.168.1.15", 1, "/page?title=hello&page=2"),
        create_event("192.168.1.15", 2, "/assets/app.js")
    ]

    alerts = detect_xss(events)

    assert alerts == []


def test_multiple_ips_have_separate_alerts():
    events = [
        create_event("192.168.1.15", 0, "/?q=<svg onload=alert(1)>"),
        create_event("192.168.1.20", 5, "/?q=<iframe src=x>")
    ]

    alerts = detect_xss(events)

    assert len(alerts) == 2
