from src.log_analyzer.parser import parse_log_line
from src.log_analyzer.normalizer import normalize_event
from src.log_analyzer.detectors.brute_force import detect_brute_force
from src.log_analyzer.detectors.suspicious_ip import detect_suspicious_ip
from src.log_analyzer.risk_scoring import calculate_risk
from src.log_analyzer.detectors.successful_login import (detect_successful_login_after_failures)


def contains_encoding_error(line):
    return any("\udc80" <= char <= "\udcff" for char in line)


def analyze_log_file(file_path):
    events = []
    malformed_lines = 0
    total_lines = 0

    with open(
        file_path,
        "r",
        encoding="utf-8",
        errors="surrogateescape"
    ) as log_file:

        for line in log_file:
            total_lines += 1

            if contains_encoding_error(line):
                malformed_lines += 1
                continue

            parsed_log = parse_log_line(line)

            if parsed_log is None:
                malformed_lines += 1
                continue

            event = normalize_event(parsed_log)
            events.append(event)

    brute_force_alerts = detect_brute_force(events)
    suspicious_ip_alerts = detect_suspicious_ip(events)
    successful_login_alerts = detect_successful_login_after_failures(events)

    all_alerts = brute_force_alerts + suspicious_ip_alerts+ successful_login_alerts
    risk_results = calculate_risk(all_alerts)

    malformed_percentage = (
        (malformed_lines / total_lines) * 100
        if total_lines > 0
        else 0.0
    )

    return {
        "total_lines": total_lines,
        "total_events": len(events),
        "malformed_lines": malformed_lines,
        "malformed_percentage": round(malformed_percentage, 2),
        "empty_file": total_lines == 0,
        "no_valid_events": len(events) == 0,
        "total_alerts": len(all_alerts),
        "alerts": all_alerts,
        "risk_results": risk_results
    }
