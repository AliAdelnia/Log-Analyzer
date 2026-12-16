from collections import defaultdict
from datetime import timedelta

from src.log_analyzer.detectors.evidence import format_event_evidence


def _collect_ssh_events(events):
    grouped = defaultdict(list)

    for event in events:
        if event.get("event_type") != "ssh_auth":
            continue

        if event.get("status_code") not in (401, 200):
            continue

        grouped[event["source_ip"]].append(event)

    return grouped


def _build_ssh_brute_force_alert(ip, burst_events):
    return {
        "source_ip": ip,
        "alert_type": "ssh_brute_force",
        "failed_attempts": len(burst_events),
        "evidence": [
            format_event_evidence(event)
            for event in burst_events[:5]
        ],
        "first_seen": burst_events[0]["event_time"],
        "last_seen": burst_events[-1]["event_time"],
        "severity": "high"
    }


def detect_ssh_brute_force(events, threshold=5, window_seconds=60):
    """
    Detect repeated failed SSH logins from one IP.
    """

    grouped = _collect_ssh_events(events)
    alerts = []
    max_gap = timedelta(seconds=window_seconds)

    for ip, ip_events in grouped.items():
        failed_events = sorted(
            (
                event
                for event in ip_events
                if event["status_code"] == 401
            ),
            key=lambda event: event["event_time"]
        )

        if not failed_events:
            continue

        burst = [failed_events[0]]

        for event in failed_events[1:]:
            if event["event_time"] - burst[-1]["event_time"] <= max_gap:
                burst.append(event)
            else:
                if len(burst) >= threshold:
                    alerts.append(_build_ssh_brute_force_alert(ip, burst))

                burst = [event]

        if len(burst) >= threshold:
            alerts.append(_build_ssh_brute_force_alert(ip, burst))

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

        failed_events = []

        for event in ip_events:
            current_time = event["event_time"]

            if event["status_code"] == 401:
                failed_events.append(event)
            elif event["status_code"] == 200:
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
                        "alert_type": "ssh_login_after_failures",
                        "failed_attempts": len(failed_events),
                        "evidence": evidence,
                        "first_seen": failed_events[0]["event_time"],
                        "last_seen": current_time,
                        "severity": "high"
                    })

                failed_events = []

    return alerts
