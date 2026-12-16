from datetime import datetime, timedelta

from src.log_analyzer.detectors.suspicious_user_agent import (
    detect_suspicious_user_agent
)


def create_event(ip, seconds, user_agent):
    return {
        "source_ip": ip,
        "event_time": datetime(2026, 12, 12, 10, 0, 0)
        + timedelta(seconds=seconds),
        "event_type": "http_request",
        "http_method": "GET",
        "resource": "/",
        "status_code": 200,
        "user_agent": user_agent,
        "severity": "low"
    }


def test_detect_known_attack_tool_user_agent():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "sqlmap/1.7.2#stable (https://sqlmap.org)"
        )
    ]

    alerts = detect_suspicious_user_agent(events)

    assert len(alerts) == 1
    alert = alerts[0]

    assert alert["source_ip"] == "192.168.1.15"
    assert alert["alert_type"] == "suspicious_user_agent"
    assert alert["severity"] == "medium"
    assert alert["user_agents"] == ["sqlmap"]
    assert alert["event_count"] == 1


def test_multiple_tools_are_grouped_per_ip():
    events = [
        create_event("192.168.1.15", 0, "Nikto/2.5.0"),
        create_event("192.168.1.15", 5, "Mozilla/5.0 (compatible; Nmap)"),
        create_event("192.168.1.20", 10, "gobuster/3.6")
    ]

    alerts = detect_suspicious_user_agent(events)

    assert len(alerts) == 2

    by_ip = {alert["source_ip"]: alert for alert in alerts}

    assert by_ip["192.168.1.15"]["event_count"] == 2
    assert by_ip["192.168.1.15"]["user_agents"] == ["nikto", "nmap"]
    assert by_ip["192.168.1.20"]["user_agents"] == ["gobuster"]


def test_normal_browser_agents_are_not_flagged():
    events = [
        create_event(
            "192.168.1.15",
            0,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/120.0"
        ),
        create_event("192.168.1.15", 1, None),
        create_event("192.168.1.15", 2, "-")
    ]

    alerts = detect_suspicious_user_agent(events)

    assert alerts == []
