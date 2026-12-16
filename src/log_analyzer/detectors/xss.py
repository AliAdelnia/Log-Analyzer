import re
from collections import defaultdict
from urllib.parse import unquote_plus


XSS_PATTERNS = [
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"<\s*/\s*script\s*>", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(
        r"\bon(?:error|load|click|mouseover|focus|submit)\s*=",
        re.IGNORECASE
    ),
    re.compile(
        r"<\s*img\b[^>]*\bon\w+\s*=",
        re.IGNORECASE
    ),
    re.compile(r"<\s*svg\b", re.IGNORECASE),
    re.compile(r"<\s*iframe\b", re.IGNORECASE),
    re.compile(r"\bdocument\.cookie\b", re.IGNORECASE),
    re.compile(r"\balert\s*\(\s*['\"]?", re.IGNORECASE),
    re.compile(
        r"<\s*body\b[^>]*\bonload\s*=",
        re.IGNORECASE
    ),
]


def is_xss(resource):
    if not resource:
        return False

    decoded = unquote_plus(resource)

    return any(
        pattern.search(decoded)
        for pattern in XSS_PATTERNS
    )


def detect_xss(events):
    """
    Detect Cross-Site Scripting attempts in HTTP request resources.
    """

    findings = defaultdict(list)

    for event in events:
        if event.get("event_type") != "http_request":
            continue

        resource = event.get("resource")

        if is_xss(resource):
            findings[event["source_ip"]].append(event)

    alerts = []

    for ip, matched_events in findings.items():
        matched_events.sort(key=lambda event: event["event_time"])

        alerts.append({
            "source_ip": ip,
            "alert_type": "xss",
            "event_count": len(matched_events),
            "evidence": [
                event["resource"] for event in matched_events[:5]
            ],
            "first_seen": matched_events[0]["event_time"],
            "last_seen": matched_events[-1]["event_time"],
            "severity": "medium"
        })

    return alerts
