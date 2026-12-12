import argparse
import sys

from src.log_analyzer.pipeline import analyze_log_file
from src.log_analyzer.reporter import (
    format_text_report,
    format_json_report
)


def create_argument_parser():
    parser = argparse.ArgumentParser(
        prog="Log Analyzer",
        description="A security log analysis tool."
    )

    parser.add_argument(
        "log_file",
        help="Path to the log file"
    )

    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)"
    )

    return parser


def main():
    parser = create_argument_parser()
    args = parser.parse_args()

    try:
        result = analyze_log_file(args.log_file)

    except FileNotFoundError:
        print(
            "Error: Log file not found: {}".format(args.log_file),
            file=sys.stderr
        )
        return 1

    except PermissionError:
        print(
            "Error: Permission denied while reading the log file.",
            file=sys.stderr
        )
        return 1

    except UnicodeDecodeError:
        print(
            "Error: Log file encoding is not supported.",
            file=sys.stderr
        )
        return 1

    if args.format == "json":
        report = format_json_report(result)
    else:
        report = format_text_report(result)

    print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
