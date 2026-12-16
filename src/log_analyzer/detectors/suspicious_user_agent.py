from collections import defaultdict


SUSPICIOUS_USER_AGENTS = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "dirbuster",
    "gobuster",
    "wfuzz",
    "hydra",
    "metasploit",
    "nuclei",
    "acunetix",
    "nessus",
    "openvas",
    "wpscan",
    "zgrab",
    "havij",
    "commix",
]


def find_suspicious_agent(user_agent):
    if not user_agent:
        return None

    lowered = user_agent.lower()

    for agent in SUSPICIOUS_USER_AGENTS:
        if agent in lowered:
            return agent

    return None


def detect_suspicious_user_agent(events):
    """
    Detect well-known scanning and attack tools in the User-Agent field.
    """

    findings = defaultdict(list)

    for event in events:
        if event.get("event_type") != "http_request":
            continue

        matched_agent = find_suspicious_agent(event.get("user_agent"))

        if matched_agent is not None:
            findings[event["source_ip"]].append((event, matched_agent))

    alerts = []

    for ip, matches in findings.items():
        matches.sort(key=lambda item: item[0]["event_time"])

        events_list = [item[0] for item in matches]
        agents = sorted({item[1] for item in matches})

        alerts.append({
            "source_ip": ip,
            "alert_type": "suspicious_user_agent",
            "event_count": len(events_list),
            "user_agents": agents,
            "first_seen": events_list[0]["event_time"],
            "last_seen": events_list[-1]["event_time"],
            "severity": "medium"
        })

    return alerts
