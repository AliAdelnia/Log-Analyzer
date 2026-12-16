import re
from collections import defaultdict
from urllib.parse import unquote_plus


PATH_TRAVERSAL_PATTERNS = [
    re.compile(r"(?:^|/)\.\.(?:/|$)"),
    re.compile(r"\.\.[\\/]"),
    re.compile(r"(?:^|/)etc/passwd\b", re.IGNORECASE),
    re.compile(r"(?:^|/)etc/shadow\b", re.IGNORECASE),
    re.compile(r"\bwin\.ini\b", re.IGNORECASE),
    re.compile(r"\bboot\.ini\b", re.IGNORECASE),
    re.compile(r"\x00"),
]


def is_path_traversal(resource):
    if not resource:
        return False

    decoded = unquote_plus(resource)

    return any(
        pattern.search(decoded)
        for pattern in PATH_TRAVERSAL_PATTERNS
    )


def detect_path_traversal(events):
    """
    Detect Path Traversal attempts in HTTP request resources.
    """

    findings = defaultdict(list)

    for event in events:
        if event.get("event_type") != "http_request":
            continue

        resource = event.get("resource")

        if is_path_traversal(resource):
            findings[event["source_ip"]].append(event)

    alerts = []

    for ip, matched_events in findings.items():
        matched_events.sort(key=lambda event: event["event_time"])

        alerts.append({
            "source_ip": ip,
            "alert_type": "path_traversal",
            "event_count": len(matched_events),
            "evidence": [
                event["resource"] for event in matched_events[:5]
            ],
            "first_seen": matched_events[0]["event_time"],
            "last_seen": matched_events[-1]["event_time"],
            "severity": "high"
        })

    return alerts
