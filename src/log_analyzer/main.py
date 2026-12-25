import argparse
import sys

from log_analyzer.pipeline import analyze_log_file
from log_analyzer.config import load_config, ConfigError
from log_analyzer.logging_config import configure_logging
from log_analyzer.filters import filter_report
from log_analyzer.reporters import get_reporter


FORMAT_ALIASES = {
    "": "text",
    "1": "text",
    "text": "text",
    "2": "json",
    "json": "json",
    "3": "csv",
    "csv": "csv",
    "4": "html",
    "html": "html"
}


def create_argument_parser():
    parser = argparse.ArgumentParser(
        prog="Log Analyzer",
        description="A security log analysis tool.",
        epilog=(
            "Run without a log file to start interactive mode: "
            "the tool shows this help, then asks for input."
        )
    )

    parser.add_argument(
        "log_file",
        nargs="?",
        default=None,
        help="Path to the log file. Omit it to start interactive mode"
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


def _ask(prompt):
    try:
        return input(prompt).strip()
    except EOFError:
        return None


def _run_analysis(
    log_file,
    report_format,
    output,
    allowlist,
    blocklist,
    config_path,
    source_ips,
    alert_types,
    min_severity,
    verbose=False,
    log_output=None
):
    configure_logging(
        level="INFO" if verbose else "WARNING",
        log_file=log_output
    )

    try:
        config = load_config(config_path)
    except ConfigError as error:
        print("Error: {}".format(error), file=sys.stderr)
        return 1

    try:
        result = analyze_log_file(
            log_file,
            allowlist=allowlist,
            blocklist=blocklist,
            config=config
        )
        result = filter_report(
            result,
            source_ips=source_ips or None,
            alert_types=alert_types or None,
            min_severity=min_severity
        )

    except FileNotFoundError:
        print(
            "Error: Log file not found: {}".format(log_file),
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

    report = get_reporter(report_format)(result)

    if output:
        try:
            with open(output, "w", encoding="utf-8") as output_file:
                output_file.write(report)

            print("Report saved successfully: {}".format(output))

        except OSError as error:
            print("Error saving report: {}".format(error), file=sys.stderr)
            return 1
    else:
        print(report)

    return 0


def run_interactive(parser):
    parser.print_help()
    print()
    print("Interactive mode. Press Enter without a path to exit.")
    print()

    log_file = _ask("Log file path: ")

    if not log_file:
        return 0

    format_choice = _ask(
        "Report format [1=text, 2=json, 3=csv, 4=html] (default: 1): "
    )

    if format_choice is None:
        return 0

    report_format = FORMAT_ALIASES.get(format_choice.lower())

    if report_format is None:
        print(
            "Error: unknown format: {}".format(format_choice),
            file=sys.stderr
        )
        return 1

    output = _ask(
        "Save report to a file (press Enter to print to the console): "
    )

    if output is None:
        return 0

    return _run_analysis(
        log_file=log_file,
        report_format=report_format,
        output=output or None,
        allowlist=[],
        blocklist=[],
        config_path=None,
        source_ips=None,
        alert_types=None,
        min_severity=None
    )


def main():
    parser = create_argument_parser()
    args = parser.parse_args()

    if args.log_file is None:
        return run_interactive(parser)

    return _run_analysis(
        log_file=args.log_file,
        report_format=args.format,
        output=args.output,
        allowlist=parse_ip_list(args.allowlist),
        blocklist=parse_ip_list(args.blocklist),
        config_path=args.config,
        source_ips=parse_ip_list(args.ip) or None,
        alert_types=parse_ip_list(args.alert_type) or None,
        min_severity=args.min_severity,
        verbose=args.verbose,
        log_output=args.log_output
    )


if __name__ == "__main__":
    sys.exit(main())
