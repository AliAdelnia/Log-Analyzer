import json
from datetime import datetime


def format_json_report(result):
    return json.dumps(
        result,
        indent=4,
        ensure_ascii=False,
        default=lambda value: (
            value.isoformat()
            if isinstance(value, datetime)
            else str(value)
        )
    )
