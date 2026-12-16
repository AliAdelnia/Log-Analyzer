
import pytest

from src.log_analyzer.risk_scoring import calculate_risk


def test_calculate_high_risk():
    alerts = [
        {
            "source_ip": "192.168.1.15",
            "alert_type": "brute_force"
        },
        {
            "source_ip": "192.168.1.15",
            "alert_type": "high_request_rate"
        },
        {
            "source_ip": "192.168.1.15",
            "alert_type": "possible_path_scanning"
        }
    ]

    results = calculate_risk(alerts)

    assert len(results) == 1
    assert results[0]["risk_score"] == 100
    assert results[0]["risk_level"] == "critical"


def test_duplicate_alert_is_not_counted_twice():
    alerts = [
        {
            "source_ip": "192.168.1.15",
            "alert_type": "brute_force"
        },
        {
            "source_ip": "192.168.1.15",
            "alert_type": "brute_force"
        }
    ]

    results = calculate_risk(alerts)

    assert results[0]["risk_score"] == 40
    assert results[0]["risk_level"] == "medium"


def test_different_ips_have_separate_scores():
    alerts = [
        {
            "source_ip": "192.168.1.15",
            "alert_type": "brute_force"
        },
        {
            "source_ip": "192.168.1.20",
            "alert_type": "high_request_rate"
        }
    ]

    results = calculate_risk(alerts)

    assert len(results) == 2

    scores = {
        result["source_ip"]: result["risk_score"]
        for result in results
    }

    assert scores["192.168.1.15"] == 40
    assert scores["192.168.1.20"] == 30


def test_empty_alerts():
    results = calculate_risk([])

    assert results == []


def test_unknown_alert_type():
    alerts = [
        {
            "source_ip": "192.168.1.15",
            "alert_type": "unknown_alert"
        }
    ]

    with pytest.raises(ValueError):
        calculate_risk(alerts)


def test_medium_risk_recommendation():
    alerts = [
        {
            "source_ip": "192.168.1.15",
            "alert_type": "high_request_rate"
        }
    ]

    results = calculate_risk(alerts)

    assert results[0]["risk_level"] == "medium"
    assert "monitoring" in results[0]["recommendation"]


def test_successful_login_after_failures_risk_score():
    alerts = [
        {
            "source_ip": "192.168.1.15",
            "alert_type": "successful_login_after_failures"
        }
    ]

    results = calculate_risk(alerts)

    assert results[0]["risk_score"] == 50
    assert results[0]["risk_level"] == "medium"


def test_combined_brute_force_and_successful_login_risk():
    alerts = [
        {
            "source_ip": "192.168.1.15",
            "alert_type": "brute_force"
        },
        {
            "source_ip": "192.168.1.15",
            "alert_type": "successful_login_after_failures"
        }
    ]

    results = calculate_risk(alerts)

    assert results[0]["risk_score"] == 90
    assert results[0]["risk_level"] == "critical"


def test_distributed_alert_scores_all_source_ips():
    alerts = [
        {
            "alert_type": "distributed_brute_force",
            "source_ips": ["192.168.1.10", "192.168.1.11"]
        }
    ]

    results = calculate_risk(alerts)

    assert len(results) == 2

    for result in results:
        assert result["risk_score"] == 60
        assert result["risk_level"] == "high"
        assert "distributed_brute_force" in result["triggered_alerts"]


def test_new_detector_alert_scores():
    alerts = [
        {"source_ip": "192.168.1.10", "alert_type": "sql_injection"},
        {"source_ip": "192.168.1.11", "alert_type": "xss"},
        {"source_ip": "192.168.1.12", "alert_type": "path_traversal"},
        {
            "source_ip": "192.168.1.13",
            "alert_type": "suspicious_user_agent"
        },
        {"source_ip": "192.168.1.14", "alert_type": "ssh_brute_force"}
    ]

    results = calculate_risk(alerts)
    scores = {
        result["source_ip"]: result["risk_score"]
        for result in results
    }

    assert scores["192.168.1.10"] == 60
    assert scores["192.168.1.11"] == 40
    assert scores["192.168.1.12"] == 50
    assert scores["192.168.1.13"] == 30
    assert scores["192.168.1.14"] == 40
