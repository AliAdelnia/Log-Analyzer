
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
    max_gap = timedelta(seconds=window_seconds)

    # Analyze each IP independently
    for ip, timestamps in failed_attempts.items():
        timestamps.sort()

        burst_start = timestamps[0]
        previous_time = timestamps[0]
        attempt_count = 1

        for current_time in timestamps[1:]:
            time_gap = current_time - previous_time

            if time_gap <= max_gap:
                attempt_count += 1
            else:
                if attempt_count >= threshold:
                    alerts.append({
                        "source_ip": ip,
                        "alert_type": "brute_force",
                        "failed_attempts": attempt_count,
                        "first_seen": burst_start,
                        "last_seen": previous_time,
                        "severity": "high"
                    })

                burst_start = current_time
                attempt_count = 1

            previous_time = current_time

        # Check the final burst
        if attempt_count >= threshold:
            alerts.append({
                "source_ip": ip,
                "alert_type": "brute_force",
                "failed_attempts": attempt_count,
                "first_seen": burst_start,
                "last_seen": previous_time,
                "severity": "high"
            })

    return alerts
