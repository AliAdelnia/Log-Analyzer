
from collections import defaultdict
from datetime import timedelta


def _find_max_window(events, window_seconds):
    """
    Find the maximum number of events within a time window.
    """

    if not events:
        return 0, None, None

    timestamps = sorted(
        event["event_time"] for event in events
    )

    max_count = 0
    best_start = None
    best_end = None

    end = 0

    for start in range(len(timestamps)):
        if end < start:
            end = start

        while (
            end < len(timestamps)
            and timestamps[end] - timestamps[start]
            <= timedelta(seconds=window_seconds)
        ):
            end += 1

        count = end - start

        if count > max_count:
            max_count = count
            best_start = timestamps[start]
            best_end = timestamps[end - 1]

    return max_count, best_start, best_end


def detect_suspicious_ip(
    events,
    request_threshold=100,
    not_found_threshold=20,
    forbidden_threshold=10,
    window_seconds=60
):
    """
    Detect suspicious IP behavior using HTTP request patterns.
    """

    ip_events = defaultdict(list)

    # Group events by source IP
    for event in events:
        ip_events[event["source_ip"]].append(event)

    alerts = []

    # Analyze each IP independently
    for ip, ip_logs in ip_events.items():

        checks = [
            {
                "event_type": "high_request_rate",
                "events": ip_logs,
                "threshold": request_threshold,
                "severity": "medium"
            },
            {
                "event_type": "possible_path_scanning",
                "events": [
                    event for event in ip_logs
                    if event["status_code"] == 404
                ],
                "threshold": not_found_threshold,
                "severity": "medium"
            },
            {
                "event_type": "excessive_forbidden_requests",
                "events": [
                    event for event in ip_logs
                    if event["status_code"] == 403
                ],
                "threshold": forbidden_threshold,
                "severity": "medium"
            }
        ]

        # Evaluate each detection rule
        for check in checks:

            count, first_seen, last_seen = _find_max_window(
                check["events"],
                window_seconds
            )

            if count >= check["threshold"]:
                alerts.append({
                    "source_ip": ip,
                    "alert_type": check["event_type"],
                    "event_count": count,
                    "threshold": check["threshold"],
                    "window_seconds": window_seconds,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "severity": check["severity"]
                })

    return alerts
