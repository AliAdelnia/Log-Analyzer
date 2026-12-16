from collections import defaultdict
from datetime import timedelta

from src.log_analyzer.detectors.evidence import format_event_evidence


def detect_successful_login_after_failures(
    events,
    threshold=3,
    window_seconds=300
):
    login_events = defaultdict(list)

    # Group login events by source IP
    for event in events:
        if (
            event["http_method"] == "POST"
            and event["resource"] == "/login"
            and (
                event["status_code"] == 401
                or 200 <= event["status_code"] < 300
            )
        ):
            login_events[event["source_ip"]].append(event)

    alerts = []
    time_window = timedelta(seconds=window_seconds)

    # Analyze each IP independently
    for ip, ip_events in login_events.items():
        ip_events.sort(key=lambda event: event["event_time"])

        failed_events = []

        for event in ip_events:
            current_time = event["event_time"]

            if event["status_code"] == 401:
                failed_events.append(event)

            elif 200 <= event["status_code"] < 300:
                # Keep only failures within the time window
                failed_events = [
                    failed_event
                    for failed_event in failed_events
                    if current_time - failed_event["event_time"]
                    <= time_window
                ]

                if len(failed_events) >= threshold:
                    evidence = [
                        format_event_evidence(failed_event)
                        for failed_event in failed_events[:5]
                    ]
                    evidence.append(format_event_evidence(event))

                    alerts.append({
                        "source_ip": ip,
                        "alert_type": "successful_login_after_failures",
                        "failed_attempts": len(failed_events),
                        "evidence": evidence,
                        "first_seen": failed_events[0]["event_time"],
                        "last_seen": current_time,
                        "severity": "high"
                    })

                # Prevent reusing old failures for later successes
                failed_events = []

    return alerts
