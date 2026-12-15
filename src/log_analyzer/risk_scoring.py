
from collections import defaultdict


ALERT_SCORES = {
    "brute_force": 40,
    "successful_login_after_failures": 50,
    "high_request_rate": 30,
    "possible_path_scanning": 40,
    "excessive_forbidden_requests": 30
}


def classify_risk(score):
    if score >= 60:
        return "high"

    if score >= 30:
        return "medium"

    return "low"


def get_recommendation(risk_level):
    recommendations = {
        "low": "Continue monitoring this IP.",
        "medium": "Increase monitoring and review suspicious activity.",
        "high": "Recommend temporary blocking after security review."
    }

    return recommendations[risk_level]


def calculate_risk(alerts):
    """
    Calculate a risk score for each IP based on unique alert types.
    """

    ip_alerts = defaultdict(set)

    # Group unique alert types by IP
    for alert in alerts:
        ip = alert["source_ip"]
        alert_type = alert["alert_type"]

        if alert_type not in ALERT_SCORES:
            raise ValueError(
                "Unknown alert type: {}".format(alert_type)
            )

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
