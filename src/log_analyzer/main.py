import argparse
import sys

from src.log_analyzer.pipeline import analyze_log_file
from src.log_analyzer.config import load_config, ConfigError
from src.log_analyzer.logging_config import configure_logging
from src.log_analyzer.filters import filter_report
from src.log_analyzer.reporters import get_reporter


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
        choices=["text", "json", "csv", "html"],
        default="text",
        help="Output format (default: text)"
    )

    parser.add_argument(
        "--output",
        help="Path to save the analysis report"
    )

    parser.add_argument(
        "--allowlist",
        default="",
        help="Comma-separated IPs or CIDR ranges to ignore"
    )

    parser.add_argument(
        "--blocklist",
        default="",
        help="Comma-separated IPs or CIDR ranges to flag"
    )

    parser.add_argument(
        "--config",
        help="Path to a JSON config file with detector thresholds"
    )

    parser.add_argument(
        "--ip",
        default="",
        help="Comma-separated source IPs to include in the report"
    )

    parser.add_argument(
        "--alert-type",
        default="",
        help="Comma-separated alert types to include in the report"
    )

    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high", "critical"],
        help="Only include alerts at or above this severity"
    )

    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Log progress messages to stderr"
    )

    parser.add_argument(
        "--log-file",
        dest="log_output",
        help="Write log messages to this file"
    )

    return parser


def parse_ip_list(value):
    return [item.strip() for item in value.split(",") if item.strip()]


def main():
    parser = create_argument_parser()
    args = parser.parse_args()

    configure_logging(
        level="INFO" if args.verbose else "WARNING",
        log_file=args.log_output
    )

    try:
        config = load_config(args.config)
    except ConfigError as error:
        print("Error: {}".format(error), file=sys.stderr)
        return 1

    try:
        result = analyze_log_file(
            args.log_file,
            allowlist=parse_ip_list(args.allowlist),
            blocklist=parse_ip_list(args.blocklist),
            config=config
        )
        result = filter_report(
            result,
            source_ips=parse_ip_list(args.ip) or None,
            alert_types=parse_ip_list(args.alert_type) or None,
            min_severity=args.min_severity
        )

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

    report = get_reporter(args.format)(result)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as output_file:
                output_file.write(report)

            print("Report saved successfully: {}".format(args.output))

        except OSError as error:
            print("Error saving report: {}".format(error), file=sys.stderr)
            return 1
    else:
        print(report)

    return 0


if __name__ == "__main__":
    sys.exit(main())
