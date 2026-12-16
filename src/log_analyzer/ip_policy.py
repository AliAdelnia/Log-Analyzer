import ipaddress
from collections import defaultdict

from src.log_analyzer.detectors.evidence import format_event_evidence


def ip_in_list(ip, entries):
    """
    Return True if the IP matches one entry.
    Entries can be single IPs or CIDR ranges.
    """

    if not ip or not entries:
        return False

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return any(entry == ip for entry in entries)

    for entry in entries:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            if entry == ip:
                return True
            continue

        if address in network:
            return True

    return False


def filter_events_by_allowlist(events, allowlist):
    """
    Remove events of allowlisted IPs before detection.
    Returns (kept_events, skipped_count).
    """

    if not allowlist:
        return list(events), 0

    kept_events = []
    skipped_count = 0

    for event in events:
        if ip_in_list(event.get("source_ip"), allowlist):
            skipped_count += 1
        else:
            kept_events.append(event)

    return kept_events, skipped_count


def detect_blocklisted_activity(events, blocklist):
    """
    Create one alert for each blocklisted IP that appears in events.
    """

    if not blocklist:
        return []

    grouped = defaultdict(list)

    for event in events:
        source_ip = event.get("source_ip")

        if ip_in_list(source_ip, blocklist):
            grouped[source_ip].append(event)

    alerts = []

    for ip, ip_events in grouped.items():
        ip_events.sort(key=lambda event: event["event_time"])

        alerts.append({
            "source_ip": ip,
            "alert_type": "blocklisted_ip_activity",
            "event_count": len(ip_events),
            "evidence": [
                format_event_evidence(event)
                for event in ip_events[:5]
            ],
            "first_seen": ip_events[0]["event_time"],
            "last_seen": ip_events[-1]["event_time"],
            "severity": "high"
        })

    return alerts
