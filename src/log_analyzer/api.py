import argparse
import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from src.log_analyzer.config import ConfigError, load_config
from src.log_analyzer.filters import filter_report
from src.log_analyzer.logging_config import configure_logging
from src.log_analyzer.pipeline import analyze_log_file
from src.log_analyzer.reporters import (
    format_csv_report,
    format_html_report,
    format_json_report
)


logger = logging.getLogger("log_analyzer.api")


def _to_list(value):
    if value is None:
        return []

    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]

    if isinstance(value, (list, tuple)):
        return list(value)

    raise ValueError("Expected a list or comma-separated string.")


def _report_content_type(report_format):
    if report_format == "csv":
        return "text/csv; charset=utf-8"

    if report_format == "html":
        return "text/html; charset=utf-8"

    return "application/json; charset=utf-8"


def format_api_report(result, report_format):
    if report_format == "csv":
        return format_csv_report(result)

    if report_format == "html":
        return format_html_report(result)

    return format_json_report(result)


class AnalyzerAPIHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        logger.info("%s - %s", self.address_string(), format % args)

    def _send(self, status, body, content_type="application/json; charset=utf-8"):
        data = body.encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status, payload):
        self._send(status, format_json_report(payload))

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        path = urlparse(self.path).path

        if path != "/analyze":
            self._send_json(404, {"error": "Not found"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length."})
            return

        raw_body = self.rfile.read(content_length) if content_length > 0 else b""

        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Request body must be valid JSON."})
            return

        if not isinstance(payload, dict):
            self._send_json(400, {"error": "JSON body must be an object."})
            return

        log_file = payload.get("log_file")

        if not isinstance(log_file, str) or not log_file:
            self._send_json(400, {"error": "'log_file' is required."})
            return

        report_format = payload.get("format", "json")

        if report_format not in ("json", "csv", "html"):
            self._send_json(
                400,
                {"error": "Unsupported format: {}".format(report_format)}
            )
            return

        try:
            allowlist = _to_list(payload.get("allowlist"))
            blocklist = _to_list(payload.get("blocklist"))
            source_ips = _to_list(payload.get("source_ips"))
            alert_types = _to_list(payload.get("alert_types"))
            config_file = payload.get("config_file")
            config = load_config(config_file)

            result = analyze_log_file(
                log_file,
                allowlist=allowlist,
                blocklist=blocklist,
                config=config
            )

            min_severity = payload.get("min_severity")
            result = filter_report(
                result,
                source_ips=source_ips or None,
                alert_types=alert_types or None,
                min_severity=min_severity
            )

        except ConfigError as error:
            self._send_json(400, {"error": str(error)})
            return
        except FileNotFoundError:
            self._send_json(
                404,
                {"error": "Log file not found: {}".format(log_file)}
            )
            return
        except PermissionError:
            self._send_json(403, {"error": "Permission denied."})
            return
        except ValueError as error:
            self._send_json(400, {"error": str(error)})
            return
        except Exception:
            logger.exception("Unexpected API error")
            self._send_json(500, {"error": "Internal server error."})
            return

        body = format_api_report(result, report_format)
        self._send(200, body, _report_content_type(report_format))


class AnalyzerHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server(host="127.0.0.1", port=8080):
    return AnalyzerHTTPServer((host, port), AnalyzerAPIHandler)


def run_server(host="127.0.0.1", port=8080):
    server = create_server(host, port)

    logger.info(
        "API server listening on http://%s:%s",
        server.server_address[0],
        server.server_address[1]
    )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("API server stopped.")
    finally:
        server.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="Log Analyzer API",
        description="Run the Log Analyzer REST API server."
    )

    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port to bind (default: 8080)"
    )

    args = parser.parse_args(argv)

    configure_logging(level="INFO")
    run_server(args.host, args.port)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
