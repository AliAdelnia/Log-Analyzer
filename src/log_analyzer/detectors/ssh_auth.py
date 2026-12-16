from collections import defaultdict
from datetime import timedelta


def _collect_ssh_events(events):
    grouped = defaultdict(list)

    for event in events:
        if event.get("event_type") != "ssh_auth":
            continue

        if event.get("status_code") not in (401, 200):
            continue

        grouped[event["source_ip"]].append(event)

    return grouped


def detect_ssh_brute_force(events, threshold=5, window_seconds=60):
    """
    Detect repeated failed SSH logins from one IP.
    """

    grouped = _collect_ssh_events(events)
    alerts = []
    max_gap = timedelta(seconds=window_seconds)

    for ip, ip_events in grouped.items():
        failed_times = sorted(
            event["event_time"]
            for event in ip_events
            if event["status_code"] == 401
        )

        if not failed_times:
            continue

        burst_start = failed_times[0]
        previous_time = failed_times[0]
        attempt_count = 1

        for current_time in failed_times[1:]:
            if current_time - previous_time <= max_gap:
                attempt_count += 1
            else:
                if attempt_count >= threshold:
                    alerts.append({
                        "source_ip": ip,
                        "alert_type": "ssh_brute_force",
                        "failed_attempts": attempt_count,
                        "first_seen": burst_start,
                        "last_seen": previous_time,
                        "severity": "high"
                    })

                burst_start = current_time
                attempt_count = 1

            previous_time = current_time

        if attempt_count >= threshold:
            alerts.append({
                "source_ip": ip,
                "alert_type": "ssh_brute_force",
                "failed_attempts": attempt_count,
                "first_seen": burst_start,
                "last_seen": previous_time,
                "severity": "high"
            })

    return alerts


def detect_ssh_successful_login(events, threshold=3, window_seconds=300):
    """
    Detect a successful SSH login after several failed attempts.
    """

    grouped = _collect_ssh_events(events)
    alerts = []
    time_window = timedelta(seconds=window_seconds)

    for ip, ip_events in grouped.items():
        ip_events.sort(key=lambda event: event["event_time"])

        failed_attempts = []

        for event in ip_events:
            current_time = event["event_time"]

            if event["status_code"] == 401:
                failed_attempts.append(current_time)
            elif event["status_code"] == 200:
                failed_attempts = [
                    timestamp
                    for timestamp in failed_attempts
                    if current_time - timestamp <= time_window
                ]

                if len(failed_attempts) >= threshold:
                    alerts.append({
                        "source_ip": ip,
                        "alert_type": "ssh_login_after_failures",
                        "failed_attempts": len(failed_attempts),
                        "first_seen": failed_attempts[0],
                        "last_seen": current_time,
                        "severity": "high"
                    })

                failed_attempts = []

    return alerts
