import json
from datetime import datetime


def format_json_report(result):
    return json.dumps(
        result,
        indent=4,
        ensure_ascii=False,
        default=lambda value: (
            value.isoformat()
            if isinstance(value, datetime)
            else str(value)
        )
    )


def format_text_report(result):
    lines = []

    lines.append("=" * 55)
    lines.append("              LOG ANALYZER REPORT")
    lines.append("=" * 55)

    lines.append("")
    lines.append("SUMMARY")
    lines.append("-" * 55)
    lines.append("Total Events       : {}".format(result["total_events"]))
    lines.append("Malformed Lines    : {}".format(result["malformed_lines"]))
    lines.append("Total Alerts       : {}".format(result["total_alerts"]))

    lines.append("")
    lines.append("SECURITY ALERTS")
    lines.append("-" * 55)

    if not result["alerts"]:
        lines.append("No suspicious activity detected.")
    else:
        for index, alert in enumerate(result["alerts"], start=1):
            lines.append("")
            lines.append("Alert #{}".format(index))
            lines.append("Source IP      : {}".format(alert["source_ip"]))
            lines.append("Alert Type     : {}".format(alert["alert_type"]))
            lines.append("Severity       : {}".format(alert["severity"]))

            if "failed_attempts" in alert:
                lines.append(
                    "Failed Attempts: {}".format(alert["failed_attempts"])
                )

            if "event_count" in alert:
                lines.append(
                    "Event Count    : {}".format(alert["event_count"])
                )

            lines.append("First Seen     : {}".format(alert["first_seen"]))
            lines.append("Last Seen      : {}".format(alert["last_seen"]))

    lines.append("")
    lines.append("RISK ASSESSMENT")
    lines.append("-" * 55)

    if not result["risk_results"]:
        lines.append("No risk assessment available.")
    else:
        for risk in result["risk_results"]:
            lines.append("")
            lines.append("Source IP      : {}".format(risk["source_ip"]))
            lines.append(
                "Risk Score     : {}/100".format(risk["risk_score"])
            )
            lines.append("Risk Level     : {}".format(risk["risk_level"]))
            lines.append(
                "Triggered Alerts: {}".format(
                    ", ".join(risk["triggered_alerts"])
                )
            )
            lines.append("Recommendation : {}".format(risk["recommendation"]))

    lines.append("")
    lines.append("=" * 55)

    return "\n".join(lines)
