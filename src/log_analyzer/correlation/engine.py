from collections import defaultdict
from datetime import datetime, timedelta

from src.log_analyzer.detectors.evidence import format_event_evidence
from src.log_analyzer.risk_scoring import get_alert_source_ips


ALERT_STAGES = {
    "brute_force": "credential_access",
    "ssh_brute_force": "credential_access",
    "distributed_brute_force": "credential_access",
    "successful_login_after_failures": "account_compromise",
    "ssh_login_after_failures": "account_compromise",
    "high_request_rate": "reconnaissance",
    "possible_path_scanning": "reconnaissance",
    "excessive_forbidden_requests": "reconnaissance",
    "suspicious_user_agent": "reconnaissance",
    "sql_injection": "exploitation",
    "xss": "exploitation",
    "path_traversal": "exploitation",
    "blocklisted_ip_activity": "policy_violation"
}

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4
}

MAX_TIMELINE_EVENTS = 50


def get_alert_stage(alert_type):
    return ALERT_STAGES.get(alert_type, "other")


def _sort_time(value):
    return value if value is not None else datetime.min


def _alert_time(alert):
    return alert.get("first_seen") or alert.get("last_seen")


def _format_time(value):
    if isinstance(value, datetime):
        return value.isoformat(sep=" ", timespec="seconds")

    return str(value)


def _build_timeline_entry_alert(alert):
    alert_type = alert["alert_type"]

    return {
        "timestamp": alert.get("first_seen") or alert.get("last_seen"),
        "kind": "alert",
        "stage": get_alert_stage(alert_type),
        "alert_type": alert_type,
        "severity": alert.get("severity", "low"),
        "description": "{} alert".format(alert_type)
    }


def _build_timeline_entry_event(event):
    return {
        "timestamp": event.get("event_time"),
        "kind": "event",
        "event_type": event.get("event_type"),
        "status_code": event.get("status_code"),
        "description": format_event_evidence(event)
    }


def _split_chains(ip_alerts, window_seconds):
    """Split alerts of one IP into chains by time gaps."""

    ordered = sorted(ip_alerts, key=lambda alert: _sort_time(_alert_time(alert)))
    max_gap = timedelta(seconds=window_seconds)
    chains = []
    current = []
    current_last_time = None

    for alert in ordered:
        alert_time = _alert_time(alert)

        if current and alert_time is not None and current_last_time is not None:
            if alert_time - current_last_time > max_gap:
                chains.append(current)
                current = []
                current_last_time = None

        current.append(alert)

        if alert_time is not None:
            if current_last_time is None or alert_time > current_last_time:
                current_last_time = alert_time

    if current:
        chains.append(current)

    return chains


def _build_chain(ip, chain_alerts, events, risk, window_seconds):
    first_times = [
        alert["first_seen"]
        for alert in chain_alerts
        if alert.get("first_seen") is not None
    ]
    last_times = [
        alert["last_seen"]
        for alert in chain_alerts
        if alert.get("last_seen") is not None
    ]

    start_time = min(first_times) if first_times else None
    end_time = max(last_times) if last_times else None

    if start_time is None:
        start_time = end_time
    if end_time is None:
        end_time = start_time

    alert_types = sorted({
        alert["alert_type"] for alert in chain_alerts
    })

    # Stages in the order they first appear on the timeline
    ordered_alerts = sorted(
        chain_alerts,
        key=lambda alert: _sort_time(_alert_time(alert))
    )
    stages = []
    for alert in ordered_alerts:
        stage = get_alert_stage(alert["alert_type"])
        if stage not in stages:
            stages.append(stage)

    matched_events = []
    if start_time is not None and end_time is not None:
        for event in events:
            if event.get("source_ip") != ip:
                continue

            event_time = event.get("event_time")
            if event_time is None:
                continue

            if start_time <= event_time <= end_time:
                matched_events.append(event)

    matched_events.sort(key=lambda event: _sort_time(event.get("event_time")))

    timeline = [
        _build_timeline_entry_alert(alert)
        for alert in ordered_alerts
    ]
    timeline.extend(
        _build_timeline_entry_event(event)
        for event in matched_events[:MAX_TIMELINE_EVENTS]
    )
    timeline.sort(
        key=lambda item: (
            _sort_time(item.get("timestamp")),
            0 if item["kind"] == "alert" else 1
        )
    )

    severity = None
    risk_score = 0

    if risk:
        risk_score = risk.get("risk_score", 0)
        severity = risk.get("risk_level")

    if severity is None:
        severity = max(
            (alert.get("severity", "low") for alert in chain_alerts),
            key=lambda value: SEVERITY_RANK.get(value, 0)
        )

    duration_seconds = None
    if start_time is not None and end_time is not None:
        duration_seconds = int((end_time - start_time).total_seconds())

    return {
        "correlation_id": None,
        "source_ip": ip,
        "start_time": start_time,
        "end_time": end_time,
        "duration_seconds": duration_seconds,
        "alert_count": len(chain_alerts),
        "event_count": len(matched_events),
        "alert_types": alert_types,
        "attack_stages": stages,
        "is_multi_stage": len(stages) >= 2,
        "severity": severity,
        "risk_score": risk_score,
        "timeline": timeline
    }


def correlate_alerts(alerts, events=None, risk_results=None, window_seconds=1800):
    """Correlate alerts and events into attack chains per source IP."""

    if events is None:
        events = []

    if risk_results is None:
        risk_results = []

    risk_by_ip = {
        risk["source_ip"]: risk for risk in risk_results
    }

    alerts_by_ip = defaultdict(list)

    for alert in alerts:
        for ip in get_alert_source_ips(alert):
            alerts_by_ip[ip].append(alert)

    correlations = []

    for ip, ip_alerts in alerts_by_ip.items():
        chains = _split_chains(ip_alerts, window_seconds)

        for chain_alerts in chains:
            correlations.append(
                _build_chain(
                    ip,
                    chain_alerts,
                    events,
                    risk_by_ip.get(ip),
                    window_seconds
                )
            )

    correlations.sort(
        key=lambda item: (_sort_time(item["start_time"]), item["source_ip"])
    )

    for index, correlation in enumerate(correlations, start=1):
        correlation["correlation_id"] = "correlation-{}".format(index)

    return correlations
