import copy

from src.log_analyzer.risk_scoring import calculate_risk
from src.log_analyzer.threat_analysis import build_threats
from src.log_analyzer.correlation import get_alert_stage


SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4
}


def _alert_matches(alert, source_ips, alert_types, min_rank):
    if source_ips:
        alert_ips = set()

        if alert.get("source_ip"):
            alert_ips.add(alert["source_ip"])

        alert_ips.update(alert.get("source_ips", []))

        if not alert_ips.intersection(source_ips):
            return False

    if alert_types and alert.get("alert_type") not in alert_types:
        return False

    if min_rank:
        rank = SEVERITY_RANK.get(alert.get("severity", "low"), 0)

        if rank < min_rank:
            return False

    return True


def _filter_correlation(correlation, source_ips, alert_types, min_rank, risk_by_ip):
    if source_ips and correlation.get("source_ip") not in source_ips:
        return None

    timeline = correlation.get("timeline", [])

    if not alert_types and not min_rank:
        return correlation

    filtered_timeline = []
    alert_types_seen = []
    stages = []

    for item in timeline:
        if item.get("kind") == "alert":
            alert = {
                "source_ip": correlation.get("source_ip"),
                "alert_type": item.get("alert_type"),
                "severity": item.get("severity")
            }

            if not _alert_matches(alert, source_ips, alert_types, min_rank):
                continue

            filtered_timeline.append(item)

            if item["alert_type"] not in alert_types_seen:
                alert_types_seen.append(item["alert_type"])

            stage = get_alert_stage(item["alert_type"])

            if stage not in stages:
                stages.append(stage)
        else:
            filtered_timeline.append(item)

    has_alert = any(
        item.get("kind") == "alert" for item in filtered_timeline
    )

    if not has_alert:
        return None

    filtered = dict(correlation)
    filtered["timeline"] = filtered_timeline
    filtered["alert_count"] = sum(
        1 for item in filtered_timeline if item.get("kind") == "alert"
    )
    filtered["alert_types"] = sorted(alert_types_seen)
    filtered["attack_stages"] = stages
    filtered["is_multi_stage"] = len(stages) >= 2

    risk = risk_by_ip.get(correlation.get("source_ip"))

    if risk:
        filtered["severity"] = risk["risk_level"]
        filtered["risk_score"] = risk["risk_score"]

    return filtered


def filter_report(
    result,
    source_ips=None,
    alert_types=None,
    min_severity=None
):
    """Filter a report by source IP, alert type and minimum severity."""

    filtered_result = copy.deepcopy(result)

    if min_severity is not None:
        if min_severity not in SEVERITY_RANK:
            raise ValueError(
                "Unknown severity: {}".format(min_severity)
            )
        min_rank = SEVERITY_RANK[min_severity]
    else:
        min_rank = 0

    source_ips = set(source_ips) if source_ips else None
    alert_types = set(alert_types) if alert_types else None

    alerts = [
        alert
        for alert in filtered_result.get("alerts", [])
        if _alert_matches(alert, source_ips, alert_types, min_rank)
    ]
    filtered_result["alerts"] = alerts
    filtered_result["total_alerts"] = len(alerts)

    risk_results = calculate_risk(alerts) if alerts else []
    filtered_result["risk_results"] = risk_results
    risk_by_ip = {
        risk["source_ip"]: risk for risk in risk_results
    }

    filtered_result["threats"] = (
        build_threats(alerts, risk_results) if alerts else []
    )

    correlations = []

    for correlation in filtered_result.get("correlations", []):
        filtered_correlation = _filter_correlation(
            correlation,
            source_ips,
            alert_types,
            min_rank,
            risk_by_ip
        )

        if filtered_correlation is not None:
            correlations.append(filtered_correlation)

    filtered_result["correlations"] = correlations
    filtered_result["total_correlations"] = len(correlations)

    return filtered_result
