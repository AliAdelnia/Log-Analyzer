from collections import defaultdict


ALERT_SCORES = {
    "brute_force": 40,
    "successful_login_after_failures": 50,
    "high_request_rate": 30,
    "possible_path_scanning": 40,
    "excessive_forbidden_requests": 30,
    "distributed_brute_force": 60,
    "sql_injection": 60,
    "xss": 40,
    "path_traversal": 50,
    "suspicious_user_agent": 30,
    "ssh_brute_force": 40,
    "ssh_login_after_failures": 50,
    "blocklisted_ip_activity": 70
}


def classify_risk(score):
    if score >= 80:
        return "critical"

    if score >= 60:
        return "high"

    if score >= 30:
        return "medium"

    return "low"


def get_recommendation(risk_level):
    recommendations = {
        "low": "Continue monitoring this IP.",
        "medium": "Increase monitoring and review suspicious activity.",
        "high": "Recommend temporary blocking after security review.",
        "critical": "Block this IP and start incident response."
    }

    return recommendations[risk_level]


def get_alert_source_ips(alert):
    if alert.get("source_ip"):
        return [alert["source_ip"]]

    return list(alert.get("source_ips", []))


def calculate_risk(alerts):
    """
    Calculate a risk score for each IP based on unique alert types.
    """

    ip_alerts = defaultdict(set)

    # Group unique alert types by IP
    for alert in alerts:
        alert_type = alert["alert_type"]

        if alert_type not in ALERT_SCORES:
            raise ValueError(
                "Unknown alert type: {}".format(alert_type)
            )

        for ip in get_alert_source_ips(alert):
            ip_alerts[ip].add(alert_type)

    results = []

    for ip, alert_types in ip_alerts.items():

        score = sum(
            ALERT_SCORES[alert_type]
            for alert_type in alert_types
        )

        # Keep the score within 0-100
        score = min(score, 100)

        risk_level = classify_risk(score)

        results.append({
            "source_ip": ip,
            "risk_score": score,
            "risk_level": risk_level,
            "triggered_alerts": sorted(alert_types),
            "recommendation": get_recommendation(risk_level)
        })

    return results
