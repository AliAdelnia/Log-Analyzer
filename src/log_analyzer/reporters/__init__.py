from src.log_analyzer.reporters.csv_reporter import format_csv_report
from src.log_analyzer.reporters.html_reporter import format_html_report
from src.log_analyzer.reporters.json_reporter import format_json_report
from src.log_analyzer.reporters.text_reporter import format_text_report


REPORTERS = {
    "text": format_text_report,
    "json": format_json_report,
    "csv": format_csv_report,
    "html": format_html_report
}


def get_reporter(format_name):
    """Return the report formatter for one format name."""

    try:
        return REPORTERS[format_name]
    except KeyError:
        raise ValueError(
            "Unknown report format: {}".format(format_name)
        )


__all__ = [
    "format_csv_report",
    "format_html_report",
    "format_json_report",
    "format_text_report",
    "get_reporter"
]
