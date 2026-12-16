from datetime import datetime, timedelta

from src.log_analyzer.detectors.sql_injection import detect_sql_injection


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


def test_detect_sql_injection_or_tautology():
    events = [
        create_event("192.168.1.15", 0, "/item?id=1' OR '1'='1")
    ]

    alerts = detect_sql_injection(events)

    assert len(alerts) == 1
    alert = alerts[0]

    assert alert["source_ip"] == "192.168.1.15"
    assert alert["alert_type"] == "sql_injection"
    assert alert["severity"] == "high"
    assert alert["event_count"] == 1
    assert alert["evidence"] == ["/item?id=1' OR '1'='1"]


def test_detect_union_select_and_comment():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "/search?q=1 UNION SELECT password FROM users"
        ),
        create_event("192.168.1.15", 5, "/login?user=admin'--")
    ]

    alerts = detect_sql_injection(events)

    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 2


def test_detect_encoded_sql_injection():
    events = [
        create_event("192.168.1.15", 0, "/item?id=1%27%20OR%20%271%27=%271")
    ]

    alerts = detect_sql_injection(events)

    assert len(alerts) == 1


def test_detect_plus_encoded_sql_injection():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "/search?q=1+UNION+SELECT+password+FROM+users"
        ),
        create_event("192.168.1.15", 1, "/item?id=1+OR+1=1")
    ]

    alerts = detect_sql_injection(events)

    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 2


def test_plus_in_normal_request_is_not_flagged():
    events = [
        create_event("192.168.1.15", 0, "/search?q=select+a+plan")
    ]

    alerts = detect_sql_injection(events)

    assert alerts == []


def test_detect_time_based_sql_injection():
    events = [
        create_event("192.168.1.15", 0, "/item?id=1 AND SLEEP(5)"),
        create_event("192.168.1.15", 1, "/item?id=1; DROP TABLE users")
    ]

    alerts = detect_sql_injection(events)

    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 2


def test_normal_requests_are_not_flagged():
    events = [
        create_event("192.168.1.15", 0, "/product?id=5"),
        create_event("192.168.1.15", 1, "/products?sort=price"),
        create_event("192.168.1.15", 2, "/articles/how-to-select-a-plan"),
        create_event("192.168.1.15", 3, "/search?q=union station")
    ]

    alerts = detect_sql_injection(events)

    assert alerts == []


def test_non_http_events_are_ignored():
    events = [
        {
            "source_ip": "192.168.1.15",
            "event_time": datetime(2026, 12, 12, 10, 0, 0),
            "event_type": "ssh_auth",
            "http_method": None,
            "resource": "/ssh/login",
            "status_code": 401,
            "severity": "low"
        }
    ]

    alerts = detect_sql_injection(events)

    assert alerts == []
