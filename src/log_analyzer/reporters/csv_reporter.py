import csv
import io
from datetime import datetime


CSV_COLUMNS = [
    "alert_type",
    "source_ip",
    "source_ips",
    "severity",
    "first_seen",
    "last_seen",
    "failed_attempts",
    "event_count",
    "unique_ip_count",
    "evidence"
]


def _format_cell(value):
    if value is None:
        return ""

    if isinstance(value, datetime):
        return value.isoformat(sep=" ", timespec="seconds")

    if isinstance(value, (list, tuple)):
        return " | ".join(str(item) for item in value)

    return str(value)


def format_csv_report(result):
    """Format alerts as CSV rows, one alert per row."""

    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)

    for alert in result.get("alerts", []):
        writer.writerow([
            _format_cell(alert.get(column))
            for column in CSV_COLUMNS
        ])

    return output.getvalue()
