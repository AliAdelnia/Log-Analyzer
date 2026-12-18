def format_text_report(result):
    lines = []

    lines.append("=" * 55)
    lines.append("              LOG ANALYZER REPORT")
    lines.append("=" * 55)

    lines.append("")
    lines.append("INPUT QUALITY")
    lines.append("-" * 55)

    total_lines = result.get(
        "total_lines",
        result["total_events"] + result["malformed_lines"]
    )

    malformed_percentage = result.get(
        "malformed_percentage",
        round(
            (result["malformed_lines"] / total_lines) * 100,
            2
        ) if total_lines > 0 else 0.0
    )

    lines.append("Total Lines        : {}".format(total_lines))
    lines.append("Total Events       : {}".format(result["total_events"]))
    lines.append("Malformed Lines    : {}".format(result["malformed_lines"]))
    lines.append(
        "Malformed Percentage: {}%".format(malformed_percentage)
    )

    if result.get("empty_file", False):
        lines.append("Input Status       : Empty File")
    elif result.get("no_valid_events", False):
        lines.append("Input Status       : No Valid Events")
    else:
        lines.append("Input Status       : Valid Events Found")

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

            if alert.get("source_ip"):
                lines.append(
                    "Source IP      : {}".format(alert["source_ip"])
                )
            else:
                lines.append(
                    "Source IPs     : {}".format(
                        ", ".join(alert.get("source_ips", []))
                    )
                )

            lines.append("Alert Type     : {}".format(alert["alert_type"]))
            lines.append("Severity       : {}".format(alert["severity"]))

            if "failed_attempts" in alert:
                lines.append(
                    "Failed Attempts: {}".format(alert["failed_attempts"])
                )

            if "unique_ip_count" in alert:
                lines.append(
                    "Unique IPs     : {}".format(alert["unique_ip_count"])
                )

            if "event_count" in alert:
                lines.append(
                    "Event Count    : {}".format(alert["event_count"])
                )

            if "user_agents" in alert:
                lines.append(
                    "User Agents    : {}".format(
                        ", ".join(alert["user_agents"])
                    )
                )

            if "evidence" in alert:
                lines.append(
                    "Evidence       : {}".format(
                        ", ".join(alert["evidence"])
                    )
                )

            lines.append("First Seen     : {}".format(alert["first_seen"]))
            lines.append("Last Seen      : {}".format(alert["last_seen"]))

    lines.append("")
    lines.append("THREAT ANALYSIS")
    lines.append("-" * 55)

    threats = result.get("threats", [])

    if not threats:
        lines.append("No threats identified.")
    else:
        for index, threat in enumerate(threats, start=1):
            lines.append("")
            lines.append("Threat #{}".format(index))
            lines.append(
                "Source IP      : {}".format(threat["source_ip"])
            )
            lines.append(
                "Threat Type    : {}".format(threat["threat_type"])
            )
            lines.append(
                "Severity       : {}".format(threat["severity"])
            )
            lines.append(
                "Risk Score     : {}/100".format(threat["risk_score"])
            )
            lines.append(
                "Alert Count    : {}".format(threat["alert_count"])
            )
            lines.append(
                "Alert Types    : {}".format(
                    ", ".join(threat["alert_types"])
                )
            )

            if threat.get("evidence"):
                lines.append(
                    "Evidence       : {}".format(
                        ", ".join(threat["evidence"])
                    )
                )

            lines.append(
                "First Seen     : {}".format(threat.get("first_seen"))
            )
            lines.append(
                "Last Seen      : {}".format(threat.get("last_seen"))
            )

    lines.append("")
    lines.append("ATTACK CORRELATION")
    lines.append("-" * 55)

    correlations = result.get("correlations", [])

    if not correlations:
        lines.append("No correlated activity detected.")
    else:
        for index, correlation in enumerate(correlations, start=1):
            lines.append("")
            lines.append("Correlation #{}".format(index))
            lines.append(
                "Source IP      : {}".format(correlation["source_ip"])
            )
            lines.append(
                "Time Range     : {} -> {}".format(
                    correlation["start_time"],
                    correlation["end_time"]
                )
            )
            lines.append(
                "Stages         : {}".format(
                    " -> ".join(correlation["attack_stages"])
                )
            )
            lines.append(
                "Multi Stage    : {}".format(
                    "Yes" if correlation["is_multi_stage"] else "No"
                )
            )
            lines.append(
                "Alert Types    : {}".format(
                    ", ".join(correlation["alert_types"])
                )
            )
            lines.append(
                "Alert Count    : {}".format(correlation["alert_count"])
            )
            lines.append(
                "Event Count    : {}".format(correlation["event_count"])
            )
            lines.append(
                "Severity       : {}".format(correlation["severity"])
            )

            timeline = correlation.get("timeline", [])

            if timeline:
                lines.append("Timeline:")

                for item in timeline:
                    if item["kind"] == "alert":
                        label = "ALERT"
                        detail = "{} ({})".format(
                            item["alert_type"],
                            item.get("stage")
                        )
                    else:
                        label = "EVENT"
                        detail = item["description"]

                    lines.append(
                        "  [{}] {} {}".format(
                            label,
                            item.get("timestamp"),
                            detail
                        )
                    )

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
