from src.log_analyzer.risk_scoring import get_alert_source_ips


THREAT_CATEGORIES = {
    "brute_force": "credential_attack",
    "successful_login_after_failures": "credential_attack",
    "ssh_brute_force": "credential_attack",
    "ssh_login_after_failures": "credential_attack",
    "distributed_brute_force": "credential_attack",
    "sql_injection": "web_attack",
    "xss": "web_attack",
    "path_traversal": "web_attack",
    "high_request_rate": "reconnaissance",
    "possible_path_scanning": "reconnaissance",
    "excessive_forbidden_requests": "reconnaissance",
    "suspicious_user_agent": "reconnaissance",
    "blocklisted_ip_activity": "policy_violation"
}


def classify_threat(alert_types):
    """
    Map alert types to one threat category.
    Mixed categories become a multi-stage attack.
    """

    categories = {
        THREAT_CATEGORIES.get(alert_type, "other")
        for alert_type in alert_types
    }

    if len(categories) == 1:
        return next(iter(categories))

    return "multi_stage_attack"


def build_threats(alerts, risk_results):
    """
    Group alerts of each source IP into one threat with shared evidence.
    """

    threats = []

    for risk in risk_results:
        source_ip = risk["source_ip"]

        ip_alerts = [
            alert for alert in alerts
            if source_ip in get_alert_source_ips(alert)
        ]

        alert_types = sorted({
            alert["alert_type"] for alert in ip_alerts
        })

        evidence = []

        for alert in ip_alerts:
            for item in alert.get("evidence", []):
                if item not in evidence:
                    evidence.append(item)

        first_seen_values = [
            alert["first_seen"]
            for alert in ip_alerts
            if alert.get("first_seen") is not None
        ]
        last_seen_values = [
            alert["last_seen"]
            for alert in ip_alerts
            if alert.get("last_seen") is not None
        ]

        threats.append({
            "source_ip": source_ip,
            "threat_type": classify_threat(alert_types),
            "severity": risk["risk_level"],
            "risk_score": risk["risk_score"],
            "alert_count": len(ip_alerts),
            "alert_types": alert_types,
            "evidence": evidence[:10],
            "first_seen": min(first_seen_values) if first_seen_values else None,
            "last_seen": max(last_seen_values) if last_seen_values else None
        })

    threats.sort(
        key=lambda threat: (-threat["risk_score"], threat["source_ip"])
    )

    return threats
