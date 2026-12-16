from datetime import datetime


def format_event_time(value):
    if isinstance(value, datetime):
        return value.isoformat(sep=" ", timespec="seconds")

    return str(value)


def format_event_evidence(event):
    """
    Build a short readable evidence string for one event.
    """

    parts = []

    if event.get("event_time") is not None:
        parts.append(format_event_time(event["event_time"]))

    if event.get("event_type") == "ssh_auth":
        user = event.get("user")

        if user:
            parts.append("user={}".format(user))

        parts.append("SSH")
    elif event.get("http_method"):
        parts.append(str(event["http_method"]))

    if event.get("resource"):
        parts.append(str(event["resource"]))

    if event.get("status_code") is not None:
        parts.append("-> {}".format(event["status_code"]))

    return " ".join(parts)
