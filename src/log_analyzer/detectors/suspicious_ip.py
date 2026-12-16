
from collections import defaultdict, Counter
from datetime import timedelta

from src.log_analyzer.detectors.evidence import format_event_evidence


def _window_evidence(events, first_seen, last_seen):
    if first_seen is None or last_seen is None:
        return []

    matched = sorted(
        (
            event for event in events
            if first_seen <= event["event_time"] <= last_seen
        ),
        key=lambda event: event["event_time"]
    )

    return [format_event_evidence(event) for event in matched[:5]]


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


def _find_path_scanning_window(
    events,
    window_seconds,
    request_threshold,
    unique_path_threshold
):
    """
    Find a time window containing enough 404 requests
    and enough unique resource paths.
    """

    if not events:
        return 0, 0, None, None

    sorted_events = sorted(
        events,
        key=lambda event: event["event_time"]
    )

    time_window = timedelta(seconds=window_seconds)

    path_counts = Counter()

    left = 0
    best_count = 0
    best_unique_paths = 0
    best_start = None
    best_end = None

    for right, event in enumerate(sorted_events):

        resource = event.get("resource")

        if resource is not None:
            path_counts[resource] += 1

        current_time = event["event_time"]

        # Remove events outside the time window
        while (
            current_time - sorted_events[left]["event_time"]
            > time_window
        ):
            old_resource = sorted_events[left].get("resource")

            if old_resource is not None:
                path_counts[old_resource] -= 1

                if path_counts[old_resource] == 0:
                    del path_counts[old_resource]

            left += 1

        event_count = right - left + 1
        unique_path_count = len(path_counts)

        if (
            event_count >= request_threshold
            and unique_path_count >= unique_path_threshold
            and event_count > best_count
        ):
            best_count = event_count
            best_unique_paths = unique_path_count
            best_start = sorted_events[left]["event_time"]
            best_end = current_time

    return (
        best_count,
        best_unique_paths,
        best_start,
        best_end
    )


def detect_suspicious_ip(
    events,
    request_threshold=100,
    not_found_threshold=20,
    forbidden_threshold=10,
    window_seconds=60,
    unique_path_threshold=8
):
    """
    Detect suspicious IP behavior using HTTP request patterns.
    """

    ip_events = defaultdict(list)

    # Group HTTP events by source IP
    for event in events:
        if event.get("event_type") != "http_request":
            continue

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
                "event_type": "excessive_forbidden_requests",
                "events": [
                    event for event in ip_logs
                    if event["status_code"] == 403
                ],
                "threshold": forbidden_threshold,
                "severity": "medium"
            }
        ]

        # Evaluate existing detection rules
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
                    "evidence": _window_evidence(
                        check["events"],
                        first_seen,
                        last_seen
                    ),
                    "threshold": check["threshold"],
                    "window_seconds": window_seconds,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "severity": check["severity"]
                })

        # Evaluate path scanning separately
        not_found_events = [
            event for event in ip_logs
            if event["status_code"] == 404
        ]

        (
            count,
            unique_path_count,
            first_seen,
            last_seen
        ) = _find_path_scanning_window(
            not_found_events,
            window_seconds,
            not_found_threshold,
            unique_path_threshold
        )

        if count >= not_found_threshold:
            alerts.append({
                "source_ip": ip,
                "alert_type": "possible_path_scanning",
                "event_count": count,
                "evidence": _window_evidence(
                    not_found_events,
                    first_seen,
                    last_seen
                ),
                "unique_path_count": unique_path_count,
                "threshold": not_found_threshold,
                "unique_path_threshold": unique_path_threshold,
                "window_seconds": window_seconds,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "severity": "medium"
            })

    return alerts
