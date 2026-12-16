from collections import defaultdict, Counter
from datetime import timedelta

from src.log_analyzer.detectors.evidence import format_event_evidence


def detect_distributed_attack(
    events,
    threshold=20,
    unique_ip_threshold=3,
    window_seconds=300
):
    """
    Detect distributed brute-force attacks across multiple IPs.

    Each detected window is reported once and the window state is reset,
    so later independent attacks are still detected.
    """

    failed_attempts = defaultdict(list)

    # Collect failed login attempts by resource
    for event in events:
        if (
            event["status_code"] == 401
            and event["http_method"] == "POST"
            and event["resource"] == "/login"
        ):
            failed_attempts[event["resource"]].append(event)

    alerts = []
    time_window = timedelta(seconds=window_seconds)

    # Analyze each login resource independently
    for resource, resource_events in failed_attempts.items():

        resource_events.sort(
            key=lambda event: event["event_time"]
        )

        ip_counts = Counter()
        left = 0

        for right, event in enumerate(resource_events):

            current_time = event["event_time"]
            ip_counts[event["source_ip"]] += 1

            # Remove events outside the sliding time window
            while (
                current_time
                - resource_events[left]["event_time"]
                > time_window
            ):
                old_ip = resource_events[left]["source_ip"]

                ip_counts[old_ip] -= 1

                if ip_counts[old_ip] == 0:
                    del ip_counts[old_ip]

                left += 1

            event_count = right - left + 1
            unique_ip_count = len(ip_counts)

            # Check distributed attack conditions
            if (
                event_count >= threshold
                and unique_ip_count >= unique_ip_threshold
            ):
                window_events = resource_events[left:right + 1]

                alerts.append({
                    "alert_type": "distributed_brute_force",
                    "source_ips": sorted(ip_counts.keys()),
                    "unique_ip_count": unique_ip_count,
                    "failed_attempts": event_count,
                    "evidence": [
                        format_event_evidence(window_event)
                        for window_event in window_events[:5]
                    ],
                    "resource": resource,
                    "first_seen": window_events[0]["event_time"],
                    "last_seen": current_time,
                    "window_seconds": window_seconds,
                    "severity": "high"
                })

                # Start a fresh window after this attack so that:
                # 1. the same events do not create duplicate alerts
                # 2. later independent attacks on the same resource
                #    are still detected
                ip_counts.clear()
                left = right + 1

    return alerts
