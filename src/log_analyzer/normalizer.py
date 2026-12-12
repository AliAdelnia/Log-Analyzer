
def normalize_event(parsed_log):
    if parsed_log is None:
        return None

    return {
        "source_ip": parsed_log["ip"],
        "event_time": parsed_log["timestamp"],
        "event_type": "http_request",
        "http_method": parsed_log["method"],
        "resource": parsed_log["path"],
        "status_code": parsed_log["status"],
        "severity": "low"
    }
