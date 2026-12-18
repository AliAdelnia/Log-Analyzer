from datetime import datetime

from src.log_analyzer.correlation import correlate_alerts, get_alert_stage


def make_alert(
    alert_type,
    ip="192.168.1.10",
    first="2026-12-12T10:00:00",
    last=None,
    severity="high"
):
    first_seen = datetime.fromisoformat(first)
    last_seen = datetime.fromisoformat(last) if last else first_seen

    return {
        "source_ip": ip,
        "alert_type": alert_type,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "severity": severity
    }


def test_alert_stage_mapping():
    assert get_alert_stage("brute_force") == "credential_access"
    assert get_alert_stage("successful_login_after_failures") == (
        "account_compromise"
    )
    assert get_alert_stage("possible_path_scanning") == "reconnaissance"
    assert get_alert_stage("sql_injection") == "exploitation"
    assert get_alert_stage("unknown_type") == "other"


def test_single_alert_creates_one_chain():
    alerts = [make_alert("brute_force")]

    correlations = correlate_alerts(alerts)

    assert len(correlations) == 1
    chain = correlations[0]

    assert chain["source_ip"] == "192.168.1.10"
    assert chain["correlation_id"] == "correlation-1"
    assert chain["alert_count"] == 1
    assert chain["alert_types"] == ["brute_force"]
    assert chain["attack_stages"] == ["credential_access"]
    assert chain["is_multi_stage"] is False
    assert chain["duration_seconds"] == 0


def test_alerts_of_one_ip_in_window_form_multi_stage_chain():
    alerts = [
        make_alert(
            "brute_force",
            first="2026-12-12T10:00:00",
            last="2026-12-12T10:00:30"
        ),
        make_alert(
            "successful_login_after_failures",
            first="2026-12-12T10:00:00",
            last="2026-12-12T10:00:40"
        ),
        make_alert(
            "possible_path_scanning",
            first="2026-12-12T10:01:00",
            last="2026-12-12T10:02:00"
        ),
        make_alert(
            "sql_injection",
            first="2026-12-12T10:02:30"
        )
    ]

    correlations = correlate_alerts(alerts, window_seconds=600)

    assert len(correlations) == 1
    chain = correlations[0]

    assert chain["alert_count"] == 4
    assert chain["is_multi_stage"] is True
    assert chain["attack_stages"] == [
        "credential_access",
        "account_compromise",
        "reconnaissance",
        "exploitation"
    ]
    assert chain["start_time"] == datetime(2026, 12, 12, 10, 0, 0)
    assert chain["end_time"] == datetime(2026, 12, 12, 10, 2, 30)
    assert chain["duration_seconds"] == 150
    assert chain["alert_types"] == [
        "brute_force",
        "possible_path_scanning",
        "sql_injection",
        "successful_login_after_failures"
    ]


def test_alerts_apart_more_than_window_are_split():
    alerts = [
        make_alert("brute_force", first="2026-12-12T10:00:00"),
        make_alert("sql_injection", first="2026-12-12T12:00:00")
    ]

    correlations = correlate_alerts(alerts, window_seconds=60)

    assert len(correlations) == 2
    assert [chain["correlation_id"] for chain in correlations] == [
        "correlation-1",
        "correlation-2"
    ]
    assert all(chain["is_multi_stage"] is False for chain in correlations)


def test_different_ips_are_not_correlated_together():
    alerts = [
        make_alert("brute_force", ip="192.168.1.10"),
        make_alert("sql_injection", ip="192.168.1.11")
    ]

    correlations = correlate_alerts(alerts)

    assert len(correlations) == 2
    assert {chain["source_ip"] for chain in correlations} == {
        "192.168.1.10",
        "192.168.1.11"
    }


def test_distributed_alert_is_linked_to_each_source_ip():
    alert = {
        "alert_type": "distributed_brute_force",
        "source_ips": ["192.168.1.10", "192.168.1.11"],
        "first_seen": datetime(2026, 12, 12, 10, 0, 0),
        "last_seen": datetime(2026, 12, 12, 10, 1, 0),
        "severity": "high"
    }

    correlations = correlate_alerts([alert])

    assert len(correlations) == 2
    assert [chain["source_ip"] for chain in correlations] == [
        "192.168.1.10",
        "192.168.1.11"
    ]
    assert all(
        chain["attack_stages"] == ["credential_access"]
        for chain in correlations
    )


def test_events_inside_chain_window_are_added_to_timeline():
    alerts = [
        make_alert(
            "brute_force",
            first="2026-12-12T10:00:00",
            last="2026-12-12T10:00:30"
        ),
        make_alert(
            "sql_injection",
            first="2026-12-12T10:01:00"
        )
    ]
    events = [
        {
            "source_ip": "192.168.1.10",
            "event_time": datetime(2026, 12, 12, 10, 0, 10),
            "event_type": "http_request",
            "http_method": "POST",
            "resource": "/login",
            "status_code": 401
        },
        {
            "source_ip": "192.168.1.10",
            "event_time": datetime(2026, 12, 12, 10, 0, 50),
            "event_type": "http_request",
            "http_method": "GET",
            "resource": "/search?q=1",
            "status_code": 200
        },
        {
            "source_ip": "192.168.1.11",
            "event_time": datetime(2026, 12, 12, 10, 0, 10),
            "event_type": "http_request",
            "http_method": "POST",
            "resource": "/login",
            "status_code": 401
        },
        {
            "source_ip": "192.168.1.10",
            "event_time": datetime(2026, 12, 12, 12, 0, 0),
            "event_type": "http_request",
            "http_method": "GET",
            "resource": "/late",
            "status_code": 200
        }
    ]

    correlations = correlate_alerts(alerts, events=events)

    chain = correlations[0]

    assert chain["event_count"] == 2
    timeline_events = [
        item for item in chain["timeline"] if item["kind"] == "event"
    ]
    assert len(timeline_events) == 2
    assert timeline_events[0]["description"].endswith("POST /login -> 401")
    assert timeline_events[1]["description"].endswith("GET /search?q=1 -> 200")

    timeline = chain["timeline"]
    timestamps = [item["timestamp"] for item in timeline]
    assert timestamps == sorted(timestamps)

    alert_entries = [
        item for item in timeline if item["kind"] == "alert"
    ]
    assert [entry["alert_type"] for entry in alert_entries] == [
        "brute_force",
        "sql_injection"
    ]
    assert alert_entries[0]["stage"] == "credential_access"
    assert alert_entries[1]["stage"] == "exploitation"


def test_chain_uses_risk_result_severity_and_score():
    alerts = [
        make_alert("brute_force"),
        make_alert("successful_login_after_failures")
    ]
    risk_results = [
        {
            "source_ip": "192.168.1.10",
            "risk_score": 90,
            "risk_level": "critical"
        }
    ]

    correlations = correlate_alerts(alerts, risk_results=risk_results)

    chain = correlations[0]

    assert chain["severity"] == "critical"
    assert chain["risk_score"] == 90


def test_chain_severity_falls_back_to_highest_alert_severity():
    alerts = [
        make_alert("brute_force", severity="low"),
        make_alert("sql_injection", severity="high")
    ]

    correlations = correlate_alerts(alerts)

    assert correlations[0]["severity"] == "high"


def test_correlations_are_sorted_by_start_time():
    alerts = [
        make_alert(
            "sql_injection",
            ip="192.168.1.11",
            first="2026-12-12T11:00:00"
        ),
        make_alert(
            "brute_force",
            ip="192.168.1.10",
            first="2026-12-12T10:00:00"
        )
    ]

    correlations = correlate_alerts(alerts)

    assert [chain["source_ip"] for chain in correlations] == [
        "192.168.1.10",
        "192.168.1.11"
    ]
    assert correlations[0]["correlation_id"] == "correlation-1"
    assert correlations[1]["correlation_id"] == "correlation-2"
