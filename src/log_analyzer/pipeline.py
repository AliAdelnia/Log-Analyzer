import logging

from log_analyzer.parser import parse_log_line, parse_ssh_log_line
from log_analyzer.normalizer import (
    normalize_event,
    normalize_ssh_event
)
from log_analyzer.detectors.brute_force import detect_brute_force
from log_analyzer.detectors.suspicious_ip import detect_suspicious_ip
from log_analyzer.detectors.distributed_attack import (
    detect_distributed_attack
)
from log_analyzer.detectors.sql_injection import detect_sql_injection
from log_analyzer.detectors.xss import detect_xss
from log_analyzer.detectors.path_traversal import detect_path_traversal
from log_analyzer.detectors.suspicious_user_agent import (
    detect_suspicious_user_agent
)
from log_analyzer.detectors.ssh_auth import (
    detect_ssh_brute_force,
    detect_ssh_successful_login
)
from log_analyzer.risk_scoring import calculate_risk
from log_analyzer.threat_analysis import build_threats
from log_analyzer.ip_policy import (
    filter_events_by_allowlist,
    detect_blocklisted_activity
)
from log_analyzer.detectors.successful_login import (
    detect_successful_login_after_failures
)
from log_analyzer.config import (
    load_config,
    get_detector_settings,
    get_correlation_settings
)
from log_analyzer.correlation import correlate_alerts
from log_analyzer.models import Report

logger = logging.getLogger("log_analyzer.pipeline")


def contains_encoding_error(line):
    return any("\udc80" <= char <= "\udcff" for char in line)


def analyze_log_file(file_path, allowlist=None, blocklist=None, config=None):
    if config is None:
        config = load_config()

    logger.info("Starting analysis of log file: %s", file_path)

    with open(
        file_path,
        "r",
        encoding="utf-8",
        errors="surrogateescape"
    ) as log_file:

        return analyze_log_lines(
            log_file,
            allowlist=allowlist,
            blocklist=blocklist,
            config=config
        )


def analyze_log_lines(lines, allowlist=None, blocklist=None, config=None):
    if config is None:
        config = load_config()

    events = []
    malformed_lines = 0
    total_lines = 0
    total_events = 0

    for line in lines:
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

    brute_force_alerts = detect_brute_force(
        events,
        **get_detector_settings(config, "brute_force")
    )
    suspicious_ip_alerts = detect_suspicious_ip(
        events,
        **get_detector_settings(config, "suspicious_ip")
    )
    successful_login_alerts = detect_successful_login_after_failures(
        events,
        **get_detector_settings(config, "successful_login")
    )
    distributed_alerts = detect_distributed_attack(
        events,
        **get_detector_settings(config, "distributed_attack")
    )
    sql_injection_alerts = detect_sql_injection(events)
    xss_alerts = detect_xss(events)
    path_traversal_alerts = detect_path_traversal(events)
    suspicious_agent_alerts = detect_suspicious_user_agent(events)
    ssh_brute_force_alerts = detect_ssh_brute_force(
        events,
        **get_detector_settings(config, "ssh_brute_force")
    )
    ssh_successful_alerts = detect_ssh_successful_login(
        events,
        **get_detector_settings(config, "ssh_successful_login")
    )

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
    correlations = correlate_alerts(
        all_alerts,
        events,
        risk_results,
        **get_correlation_settings(config)
    )

    malformed_percentage = (
        (malformed_lines / total_lines) * 100
        if total_lines > 0
        else 0.0
    )

    result = {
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
        "threats": threats,
        "total_correlations": len(correlations),
        "correlations": correlations
    }

    logger.info(
        "Analysis finished: lines=%d events=%d alerts=%d",
        total_lines,
        total_events,
        len(all_alerts)
    )

    return Report.from_dict(result).to_dict()
