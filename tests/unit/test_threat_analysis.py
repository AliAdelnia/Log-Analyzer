from datetime import datetime

from src.log_analyzer.risk_scoring import calculate_risk
from src.log_analyzer.threat_analysis import build_threats, classify_threat


def test_single_category_alert_types():
    assert classify_threat(["brute_force"]) == "credential_attack"
    assert classify_threat(["sql_injection", "xss"]) == "web_attack"
    assert classify_threat(["high_request_rate"]) == "reconnaissance"


def test_mixed_categories_become_multi_stage_attack():
    assert classify_threat(
        ["possible_path_scanning", "sql_injection"]
    ) == "multi_stage_attack"


def test_alerts_of_one_ip_are_grouped_into_one_threat():
    alerts = [
        {
            "source_ip": "192.168.1.15",
            "alert_type": "brute_force",
            "evidence": ["event A"],
            "first_seen": datetime(2026, 12, 12, 10, 0, 0),
            "last_seen": datetime(2026, 12, 12, 10, 0, 40)
        },
        {
            "source_ip": "192.168.1.15",
            "alert_type": "successful_login_after_failures",
            "evidence": ["event B"],
            "first_seen": datetime(2026, 12, 12, 10, 0, 50),
            "last_seen": datetime(2026, 12, 12, 10, 0, 50)
        }
    ]
    risk_results = calculate_risk(alerts)

    threats = build_threats(alerts, risk_results)

    assert len(threats) == 1
    threat = threats[0]

    assert threat["source_ip"] == "192.168.1.15"
    assert threat["threat_type"] == "credential_attack"
    assert threat["severity"] == "critical"
    assert threat["risk_score"] == 90
    assert threat["alert_count"] == 2
    assert threat["alert_types"] == [
        "brute_force",
        "successful_login_after_failures"
    ]
    assert threat["evidence"] == ["event A", "event B"]
    assert threat["first_seen"] == datetime(2026, 12, 12, 10, 0, 0)
    assert threat["last_seen"] == datetime(2026, 12, 12, 10, 0, 50)


def test_threats_are_sorted_by_risk_score():
    alerts = [
        {
            "source_ip": "192.168.1.10",
            "alert_type": "suspicious_user_agent"
        },
        {
            "source_ip": "192.168.1.11",
            "alert_type": "sql_injection"
        }
    ]
    risk_results = calculate_risk(alerts)

    threats = build_threats(alerts, risk_results)

    assert [threat["source_ip"] for threat in threats] == [
        "192.168.1.11",
        "192.168.1.10"
    ]


def test_distributed_alert_links_all_source_ips():
    alerts = [
        {
            "alert_type": "distributed_brute_force",
            "source_ips": ["192.168.1.10", "192.168.1.11"],
            "evidence": ["shared evidence"]
        }
    ]
    risk_results = calculate_risk(alerts)

    threats = build_threats(alerts, risk_results)

    assert len(threats) == 2
    assert all(
        threat["evidence"] == ["shared evidence"]
        for threat in threats
    )
    assert all(
        threat["threat_type"] == "credential_attack"
        for threat in threats
    )


def test_evidence_is_deduplicated_and_limited():
    alerts = [
        {
            "source_ip": "192.168.1.10",
            "alert_type": "xss",
            "evidence": ["e{}".format(i) for i in range(8)]
        },
        {
            "source_ip": "192.168.1.10",
            "alert_type": "path_traversal",
            "evidence": [
                "e0",
                "extra1",
                "extra2",
                "extra3"
            ]
        }
    ]
    risk_results = calculate_risk(alerts)

    threats = build_threats(alerts, risk_results)

    assert len(threats[0]["evidence"]) == 10
    assert threats[0]["evidence"].count("e0") == 1
