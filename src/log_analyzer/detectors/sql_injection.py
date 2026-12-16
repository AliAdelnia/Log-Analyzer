import re
from collections import defaultdict
from urllib.parse import unquote_plus


SQL_INJECTION_PATTERNS = [
    re.compile(r"\bunion\b(?:\s+all)?\s+\bselect\b", re.IGNORECASE),
    re.compile(r"\bselect\b\s+[^;]+?\bfrom\b", re.IGNORECASE),
    re.compile(r"'\s*(?:or|and)\s*'?\w+'?\s*=\s*'?\w+", re.IGNORECASE),
    re.compile(r"\b(?:or|and)\b\s+\d+\s*=\s*\d+", re.IGNORECASE),
    re.compile(r"'\s*(?:--|#)"),
    re.compile(r";\s*(?:drop|delete|update|insert)\b", re.IGNORECASE),
    re.compile(r"\bsleep\s*\(\s*\d+\s*\)", re.IGNORECASE),
    re.compile(r"\bbenchmark\s*\(", re.IGNORECASE),
    re.compile(r"\bwaitfor\s+delay\b", re.IGNORECASE),
    re.compile(r"\binformation_schema\b", re.IGNORECASE),
    re.compile(r"\bxp_cmdshell\b", re.IGNORECASE),
]


def is_sql_injection(resource):
    if not resource:
        return False

    decoded = unquote_plus(resource)

    return any(
        pattern.search(decoded)
        for pattern in SQL_INJECTION_PATTERNS
    )


def detect_sql_injection(events):
    """
    Detect SQL Injection attempts in HTTP request resources.
    """

    findings = defaultdict(list)

    for event in events:
        if event.get("event_type") != "http_request":
            continue

        resource = event.get("resource")

        if is_sql_injection(resource):
            findings[event["source_ip"]].append(event)

    alerts = []

    for ip, matched_events in findings.items():
        matched_events.sort(key=lambda event: event["event_time"])

        alerts.append({
            "source_ip": ip,
            "alert_type": "sql_injection",
            "event_count": len(matched_events),
            "evidence": [
                event["resource"] for event in matched_events[:5]
            ],
            "first_seen": matched_events[0]["event_time"],
            "last_seen": matched_events[-1]["event_time"],
            "severity": "high"
        })

    return alerts
