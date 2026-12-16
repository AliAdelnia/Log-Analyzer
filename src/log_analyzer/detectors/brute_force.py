from collections import defaultdict
from datetime import timedelta

from src.log_analyzer.detectors.evidence import format_event_evidence


def _build_alert(ip, burst_events):
    return {
        "source_ip": ip,
        "alert_type": "brute_force",
        "failed_attempts": len(burst_events),
        "evidence": [
            format_event_evidence(event)
            for event in burst_events[:5]
        ],
        "first_seen": burst_events[0]["event_time"],
        "last_seen": burst_events[-1]["event_time"],
        "severity": "high"
    }


def detect_brute_force(events, threshold=5, window_seconds=60):
    failed_attempts = defaultdict(list)

    # Group failed login attempts by source IP
    for event in events:
        if (
            event["status_code"] == 401
            and event["http_method"] == "POST"
            and event["resource"] == "/login"
        ):
            failed_attempts[event["source_ip"]].append(event)

    alerts = []
    max_gap = timedelta(seconds=window_seconds)

    # Analyze each IP independently
    for ip, ip_events in failed_attempts.items():
        ip_events.sort(key=lambda event: event["event_time"])

        burst = [ip_events[0]]

        for event in ip_events[1:]:
            time_gap = event["event_time"] - burst[-1]["event_time"]

            if time_gap <= max_gap:
                burst.append(event)
            else:
                if len(burst) >= threshold:
                    alerts.append(_build_alert(ip, burst))

                burst = [event]

        # Check the final burst
        if len(burst) >= threshold:
            alerts.append(_build_alert(ip, burst))

    return alerts
