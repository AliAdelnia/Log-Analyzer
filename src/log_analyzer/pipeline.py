from src.log_analyzer.parser import parse_log_line
from src.log_analyzer.normalizer import normalize_event
from src.log_analyzer.detectors.brute_force import detect_brute_force
from src.log_analyzer.detectors.suspicious_ip import detect_suspicious_ip
from src.log_analyzer.risk_scoring import calculate_risk


def analyze_log_file(file_path):
    events = []
    malformed_lines = 0

    with open(file_path, "r", encoding="utf-8") as log_file:
        for line in log_file:
            parsed_log = parse_log_line(line)

            if parsed_log is None:
                malformed_lines += 1
                continue

            event = normalize_event(parsed_log)
            events.append(event)

    brute_force_alerts = detect_brute_force(events)
    suspicious_ip_alerts = detect_suspicious_ip(events)

    all_alerts = brute_force_alerts + suspicious_ip_alerts

    risk_results = calculate_risk(all_alerts)

    return {
        "total_events": len(events),
        "malformed_lines": malformed_lines,
        "total_alerts": len(all_alerts),
        "alerts": all_alerts,
        "risk_results": risk_results
    }
