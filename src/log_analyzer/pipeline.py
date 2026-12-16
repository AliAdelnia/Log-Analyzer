from src.log_analyzer.parser import parse_log_line, parse_ssh_log_line
from src.log_analyzer.normalizer import (
    normalize_event,
    normalize_ssh_event
)
from src.log_analyzer.detectors.brute_force import detect_brute_force
from src.log_analyzer.detectors.suspicious_ip import detect_suspicious_ip
from src.log_analyzer.detectors.distributed_attack import (
    detect_distributed_attack
)
from src.log_analyzer.detectors.sql_injection import detect_sql_injection
from src.log_analyzer.detectors.xss import detect_xss
from src.log_analyzer.detectors.path_traversal import detect_path_traversal
from src.log_analyzer.detectors.suspicious_user_agent import (
    detect_suspicious_user_agent
)
from src.log_analyzer.detectors.ssh_auth import (
    detect_ssh_brute_force,
    detect_ssh_successful_login
)
from src.log_analyzer.risk_scoring import calculate_risk
from src.log_analyzer.threat_analysis import build_threats
from src.log_analyzer.ip_policy import (
    filter_events_by_allowlist,
    detect_blocklisted_activity
)
from src.log_analyzer.detectors.successful_login import (
    detect_successful_login_after_failures
)


def contains_encoding_error(line):
    return any("\udc80" <= char <= "\udcff" for char in line)


def analyze_log_file(file_path, allowlist=None, blocklist=None):
    events = []
    malformed_lines = 0
    total_lines = 0
    total_events = 0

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

            if parsed_log is not None:
                event = normalize_event(parsed_log)
                events.append(event)
                continue

            parsed_ssh_log = parse_ssh_log_line(line)

            if parsed_ssh_log is not None:
                event = normalize_ssh_event(parsed_ssh_log)
                events.append(event)
                continue

            malformed_lines += 1

    total_events = len(events)

    events, allowlisted_events = filter_events_by_allowlist(
        events,
        allowlist
    )
    blocklist_alerts = detect_blocklisted_activity(events, blocklist)

    brute_force_alerts = detect_brute_force(events)
    suspicious_ip_alerts = detect_suspicious_ip(events)
    successful_login_alerts = detect_successful_login_after_failures(events)
    distributed_alerts = detect_distributed_attack(events)
    sql_injection_alerts = detect_sql_injection(events)
    xss_alerts = detect_xss(events)
    path_traversal_alerts = detect_path_traversal(events)
    suspicious_agent_alerts = detect_suspicious_user_agent(events)
    ssh_brute_force_alerts = detect_ssh_brute_force(events)
    ssh_successful_alerts = detect_ssh_successful_login(events)

    all_alerts = (
        brute_force_alerts
        + suspicious_ip_alerts
        + successful_login_alerts
        + distributed_alerts
        + sql_injection_alerts
        + xss_alerts
        + path_traversal_alerts
        + suspicious_agent_alerts
        + ssh_brute_force_alerts
        + ssh_successful_alerts
        + blocklist_alerts
    )
    risk_results = calculate_risk(all_alerts)
    threats = build_threats(all_alerts, risk_results)

    malformed_percentage = (
        (malformed_lines / total_lines) * 100
        if total_lines > 0
        else 0.0
    )

    return {
        "total_lines": total_lines,
        "total_events": total_events,
        "malformed_lines": malformed_lines,
        "malformed_percentage": round(malformed_percentage, 2),
        "empty_file": total_lines == 0,
        "no_valid_events": total_events == 0,
        "allowlisted_events": allowlisted_events,
        "total_alerts": len(all_alerts),
        "alerts": all_alerts,
        "risk_results": risk_results,
        "threats": threats
    }
