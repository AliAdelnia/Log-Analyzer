
import re
import ipaddress
from datetime import datetime


LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) '
    r'(?P<ident>\S+) '
    r'(?P<user>\S+) '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<request>[^"]*)" '
    r'(?P<status>[1-5]\d{2})'
    r'(?: (?P<size>\d+|-))?'
        r'(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?'
    r'\s*$'
)



def parse_timestamp(value):
    formats = [
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S"
    ]

    for date_format in formats:
        try:
            return datetime.strptime(value, date_format)
        except ValueError:
            continue

    return None




def parse_request(request):
    if not request or request == "-":
        return None, None, None

    parts = request.split()

    if len(parts) == 3:
        method, path, protocol = parts

        if not method[0].isalpha() or not re.fullmatch(
            r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", method
        ):
            return None, None, None

        if not path:
            return None, None, None

        if not re.fullmatch(r"HTTP/\d+(?:\.\d+)?", protocol):
            return None, None, None

        return method, path, protocol

    if len(parts) == 2:
        method, path = parts

        if not method[0].isalpha() or not re.fullmatch(
            r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", method
        ):
            return None, None, None

        if not path or path.startswith("HTTP/"):
            return None, None, None

        return method, path, None

    return None, None, None



def parse_log_line(line):
    match = LOG_PATTERN.match(line.strip())

    if not match:
        return None

    data = match.groupdict()

    try:
        ip = str(ipaddress.ip_address(data["ip"]))
    except ValueError:
        return None

    timestamp = parse_timestamp(data["timestamp"])

    if timestamp is None:
        return None

    method, path, protocol = parse_request(data["request"])

    if data["request"] != "-" and method is None:
        return None

    size = data["size"]

    return {
        "ip": ip,
        "timestamp": timestamp,
        "method": method,
        "path": path,
        "protocol": protocol,
        "status": int(data["status"]),
        "remote_user": (
            None if data["user"] == "-" else data["user"]
        ),
        "response_size": (
            None if size is None or size == "-" else int(size)
        ),
        "referer": data["referer"],
        "user_agent": data["user_agent"],
        "raw_request": data["request"]
    }


