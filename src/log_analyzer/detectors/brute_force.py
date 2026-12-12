
from collections import defaultdict
from datetime import timedelta


def detect_brute_force(events, threshold=5, window_seconds=60):
    failed_attempts = defaultdict(list)

    # Group failed login attempts by source IP
    for event in events:
        if (
            event["status_code"] == 401
            and event["http_method"] == "POST"
            and event["resource"] == "/login"
        ):
            failed_attempts[event["source_ip"]].append(
                event["event_time"]
            )

    alerts = []

    # Analyze each IP independently
    for ip, timestamps in failed_attempts.items():

        timestamps.sort()

        for start in range(len(timestamps)):
            end = start

            # Count attempts within the time window
            while (
                end < len(timestamps)
                and timestamps[end] - timestamps[start]
                <= timedelta(seconds=window_seconds)
            ):
                end += 1

            attempt_count = end - start

            if attempt_count >= threshold:
                alerts.append({
                    "source_ip": ip,
                    "alert_type": "brute_force",
                    "failed_attempts": attempt_count,
                    "first_seen": timestamps[start],
                    "last_seen": timestamps[end - 1],
                    "severity": "high"
                })

                break

    return alerts
