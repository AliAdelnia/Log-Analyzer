
import re
from datetime import datetime


LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) - - '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) (?P<protocol>HTTP/\d\.\d)" '
    r'(?P<status>\d{3})'
)


def parse_log_line(line):
    match = LOG_PATTERN.match(line.strip())

    if not match:
        return None

    data = match.groupdict()

    try:
        timestamp = datetime.strptime(
            data["timestamp"],
            "%d/%b/%Y:%H:%M:%S"
        )
    except ValueError:
        return None

    return {
        "ip": data["ip"],
        "timestamp": timestamp,
        "method": data["method"],
        "path": data["path"],
        "protocol": data["protocol"],
        "status": int(data["status"])
    }
