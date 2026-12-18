import html


def _escape(value):
    if value is None:
        return ""

    return html.escape(str(value), quote=True)


def _format_list(value, separator=", "):
    if not value:
        return ""

    if isinstance(value, (list, tuple)):
        return _escape(separator.join(str(item) for item in value))

    return _escape(value)


def _format_time(value):
    if value is None:
        return ""

    return _escape(value)


def _build_summary(result):
    total_lines = result.get(
        "total_lines",
        result.get("total_events", 0) + result.get("malformed_lines", 0)
    )

    return """
    <section>
        <h2>Summary</h2>
        <table>
            <tbody>
                <tr><th>Total Lines</th><td>{total_lines}</td></tr>
                <tr><th>Total Events</th><td>{total_events}</td></tr>
                <tr><th>Malformed Lines</th><td>{malformed_lines}</td></tr>
                <tr><th>Total Alerts</th><td>{total_alerts}</td></tr>
                <tr><th>Total Correlations</th><td>{total_correlations}</td></tr>
            </tbody>
        </table>
    </section>
    """.format(
        total_lines=_escape(total_lines),
        total_events=_escape(result.get("total_events", 0)),
        malformed_lines=_escape(result.get("malformed_lines", 0)),
        total_alerts=_escape(result.get("total_alerts", len(result.get("alerts", [])))),
        total_correlations=_escape(result.get(
            "total_correlations",
            len(result.get("correlations", []))
        ))
    )


def _build_alerts(result):
    alerts = result.get("alerts", [])

    if not alerts:
        return """
        <section>
            <h2>Alerts</h2>
            <p>No suspicious activity detected.</p>
        </section>
        """

    rows = []

    for alert in alerts:
        rows.append("""
            <tr>
                <td>{source}</td>
                <td>{alert_type}</td>
                <td>{severity}</td>
                <td>{first_seen}</td>
                <td>{last_seen}</td>
                <td>{evidence}</td>
            </tr>
        """.format(
            source=_format_list(alert.get("source_ips")) or _escape(alert.get("source_ip")),
            alert_type=_escape(alert.get("alert_type")),
            severity=_escape(alert.get("severity")),
            first_seen=_format_time(alert.get("first_seen")),
            last_seen=_format_time(alert.get("last_seen")),
            evidence=_format_list(alert.get("evidence"), separator=" | ")
        ))

    return """
    <section>
        <h2>Alerts</h2>
        <table>
            <thead>
                <tr>
                    <th>Source IP</th>
                    <th>Alert Type</th>
                    <th>Severity</th>
                    <th>First Seen</th>
                    <th>Last Seen</th>
                    <th>Evidence</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </section>
    """.format(rows="".join(rows))


def _build_threats(result):
    threats = result.get("threats", [])

    if not threats:
        return """
        <section>
            <h2>Threats</h2>
            <p>No threats identified.</p>
        </section>
        """

    rows = []

    for threat in threats:
        rows.append("""
            <tr>
                <td>{source_ip}</td>
                <td>{threat_type}</td>
                <td>{severity}</td>
                <td>{risk_score}/100</td>
                <td>{alert_types}</td>
            </tr>
        """.format(
            source_ip=_escape(threat.get("source_ip")),
            threat_type=_escape(threat.get("threat_type")),
            severity=_escape(threat.get("severity")),
            risk_score=_escape(threat.get("risk_score")),
            alert_types=_format_list(threat.get("alert_types"))
        ))

    return """
    <section>
        <h2>Threats</h2>
        <table>
            <thead>
                <tr>
                    <th>Source IP</th>
                    <th>Threat Type</th>
                    <th>Severity</th>
                    <th>Risk Score</th>
                    <th>Alert Types</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </section>
    """.format(rows="".join(rows))


def _build_correlations(result):
    correlations = result.get("correlations", [])

    if not correlations:
        return """
        <section>
            <h2>Attack Correlation</h2>
            <p>No correlated activity detected.</p>
        </section>
        """

    blocks = []

    for index, correlation in enumerate(correlations, start=1):
        timeline_items = []

        for item in correlation.get("timeline", []):
            if item.get("kind") == "alert":
                detail = "{} ({})".format(
                    item.get("alert_type"),
                    item.get("stage")
                )
                label = "ALERT"
            else:
                detail = item.get("description")
                label = "EVENT"

            timeline_items.append(
                "<li><strong>[{}]</strong> {} {}</li>".format(
                    _escape(label),
                    _format_time(item.get("timestamp")),
                    _escape(detail)
                )
            )

        timeline_html = (
            "<ul>{}</ul>".format("".join(timeline_items))
            if timeline_items
            else "<p>No timeline entries.</p>"
        )

        blocks.append("""
        <div class="correlation">
            <h3>Correlation #{index}</h3>
            <table>
                <tbody>
                    <tr><th>Source IP</th><td>{source_ip}</td></tr>
                    <tr><th>Time Range</th><td>{start_time} -&gt; {end_time}</td></tr>
                    <tr><th>Stages</th><td>{stages}</td></tr>
                    <tr><th>Multi Stage</th><td>{multi_stage}</td></tr>
                    <tr><th>Alert Types</th><td>{alert_types}</td></tr>
                    <tr><th>Severity</th><td>{severity}</td></tr>
                </tbody>
            </table>
            <h4>Timeline</h4>
            {timeline}
        </div>
        """.format(
            index=index,
            source_ip=_escape(correlation.get("source_ip")),
            start_time=_format_time(correlation.get("start_time")),
            end_time=_format_time(correlation.get("end_time")),
            stages=_format_list(correlation.get("attack_stages"), separator=" -> "),
            multi_stage="Yes" if correlation.get("is_multi_stage") else "No",
            alert_types=_format_list(correlation.get("alert_types")),
            severity=_escape(correlation.get("severity")),
            timeline=timeline_html
        ))

    return """
    <section>
        <h2>Attack Correlation</h2>
        {blocks}
    </section>
    """.format(blocks="".join(blocks))


def _build_risks(result):
    risks = result.get("risk_results", [])

    if not risks:
        return """
        <section>
            <h2>Risk Assessment</h2>
            <p>No risk assessment available.</p>
        </section>
        """

    rows = []

    for risk in risks:
        rows.append("""
            <tr>
                <td>{source_ip}</td>
                <td>{risk_score}/100</td>
                <td>{risk_level}</td>
                <td>{triggered_alerts}</td>
                <td>{recommendation}</td>
            </tr>
        """.format(
            source_ip=_escape(risk.get("source_ip")),
            risk_score=_escape(risk.get("risk_score")),
            risk_level=_escape(risk.get("risk_level")),
            triggered_alerts=_format_list(risk.get("triggered_alerts")),
            recommendation=_escape(risk.get("recommendation"))
        ))

    return """
    <section>
        <h2>Risk Assessment</h2>
        <table>
            <thead>
                <tr>
                    <th>Source IP</th>
                    <th>Risk Score</th>
                    <th>Risk Level</th>
                    <th>Triggered Alerts</th>
                    <th>Recommendation</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </section>
    """.format(rows="".join(rows))


def format_html_report(result):
    """Build a standalone HTML report."""

    body = "".join([
        _build_summary(result),
        _build_alerts(result),
        _build_threats(result),
        _build_correlations(result),
        _build_risks(result)
    ])

    return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Log Analyzer Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 24px; color: #222; }}
        h1 {{ margin-bottom: 4px; }}
        h2 {{ border-bottom: 1px solid #ccc; padding-bottom: 4px; }}
        table {{ border-collapse: collapse; margin: 8px 0 16px; width: 100%; }}
        th, td {{ border: 1px solid #ccc; padding: 6px 8px; text-align: left; vertical-align: top; }}
        th {{ background: #f2f2f2; }}
        .correlation {{ border: 1px solid #ddd; padding: 8px 12px; margin-bottom: 12px; }}
        ul {{ margin-top: 4px; }}
    </style>
</head>
<body>
    <h1>Log Analyzer Report</h1>
    {body}
</body>
</html>
""".format(body=body)
