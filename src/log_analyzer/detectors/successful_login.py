from collections import defaultdict
from datetime import timedelta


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

        failed_attempts = []

        for event in ip_events:
            current_time = event["event_time"]

            if event["status_code"] == 401:
                failed_attempts.append(current_time)

            elif 200 <= event["status_code"] < 300:
                # Keep only failures within the time window
                failed_attempts = [
                    timestamp
                    for timestamp in failed_attempts
                    if current_time - timestamp <= time_window
                ]

                if len(failed_attempts) >= threshold:
                    alerts.append({
                        "source_ip": ip,
                        "alert_type": "successful_login_after_failures",
                        "failed_attempts": len(failed_attempts),
                        "first_seen": failed_attempts[0],
                        "last_seen": current_time,
                        "severity": "high"
                    })

                # Prevent reusing old failures for later successes
                failed_attempts = []

    return alerts
