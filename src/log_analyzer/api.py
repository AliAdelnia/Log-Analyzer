import argparse
import hmac
import json
import logging
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from log_analyzer.config import ConfigError, load_config
from log_analyzer.filters import filter_report
from log_analyzer.logging_config import configure_logging
from log_analyzer.pipeline import analyze_log_file, analyze_log_lines
from log_analyzer.reporters import (
    format_csv_report,
    format_html_report,
    format_json_report
)
from log_analyzer.webui import PAGE_HTML


logger = logging.getLogger("log_analyzer.api")

MAX_BODY_SIZE = 1 * 1024 * 1024
MAX_LOG_FILE_SIZE = 50 * 1024 * 1024
REQUEST_TIMEOUT_SECONDS = 30
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


class RequestTooLarge(Exception):
    pass


def _to_list(value):
    if value is None:
        return []

    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]

    if isinstance(value, (list, tuple)):
        items = []

        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(
                    "Expected a list of non-empty strings."
                )
            items.append(item.strip())

        return items

    raise ValueError("Expected a list or comma-separated string.")


def _resolve_path(raw_path, allowed_root):
    root = Path(allowed_root).resolve()
    candidate = Path(raw_path)

    if not candidate.is_absolute():
        candidate = root / candidate

    candidate = candidate.resolve()

    try:
        candidate.relative_to(root)
    except ValueError:
        raise PermissionError(
            "Path is outside the allowed directory: {}".format(raw_path)
        )

    return str(candidate)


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
    timeout = REQUEST_TIMEOUT_SECONDS
    server_version = "LogAnalyzerAPI/1.0"

    def log_message(self, format, *args):
        logger.info("%s - %s", self.address_string(), format % args)

    def _send(self, status, body, content_type="application/json; charset=utf-8"):
        data = body.encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status, payload):
        self._send(status, format_json_report(payload))

    def _is_authorized(self):
        token = getattr(self.server, "auth_token", None)

        if not token:
            return True

        header = self.headers.get("Authorization", "")

        if not header.startswith("Bearer "):
            return False

        return hmac.compare_digest(header[len("Bearer "):], token)

    def do_GET(self):
        path = urlparse(self.path).path

        if path in ("/", "/index.html"):
            self._send(200, PAGE_HTML, "text/html; charset=utf-8")
            return

        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        path = urlparse(self.path).path

        if path != "/analyze":
            self._send_json(404, {"error": "Not found"})
            return

        if not self._is_authorized():
            self._send_json(401, {"error": "Unauthorized."})
            return

        content_length_header = self.headers.get("Content-Length")

        if content_length_header is None:
            self._send_json(411, {"error": "Content-Length header is required."})
            return

        try:
            content_length = int(content_length_header)
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length."})
            return

        if content_length < 0:
            self._send_json(400, {"error": "Invalid Content-Length."})
            return

        if content_length > MAX_BODY_SIZE:
            self._send_json(
                413,
                {"error": "Request body too large."}
            )
            return

        try:
            raw_body = self.rfile.read(content_length) if content_length > 0 else b""
        except OSError:
            self._send_json(400, {"error": "Failed to read request body."})
            return

        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Request body must be valid JSON."})
            return

        if not isinstance(payload, dict):
            self._send_json(400, {"error": "JSON body must be an object."})
            return

        log_file = payload.get("log_file")
        log_content = payload.get("log_content")

        if log_content is not None:
            if log_file is not None:
                self._send_json(
                    400,
                    {
                        "error": (
                            "Use either 'log_file' or 'log_content', "
                            "not both."
                        )
                    }
                )
                return

            if not isinstance(log_content, str) or not log_content.strip():
                self._send_json(
                    400,
                    {"error": "'log_content' must be a non-empty string."}
                )
                return

        elif not isinstance(log_file, str) or not log_file:
            self._send_json(
                400,
                {"error": "'log_file' or 'log_content' is required."}
            )
            return

        report_format = payload.get("format", "json")

        if report_format not in ("json", "csv", "html"):
            self._send_json(
                400,
                {"error": "Unsupported format: {}".format(report_format)}
            )
            return

        try:
            if log_content is None:
                log_file = _resolve_path(
                    log_file,
                    self.server.allowed_root
                )

            allowlist = _to_list(payload.get("allowlist"))
            blocklist = _to_list(payload.get("blocklist"))
            source_ips = _to_list(payload.get("source_ips"))
            alert_types = _to_list(payload.get("alert_types"))
            config_file = payload.get("config_file")

            if config_file is not None:
                if not isinstance(config_file, str) or not config_file:
                    self._send_json(
                        400,
                        {"error": "'config_file' must be a path string."}
                    )
                    return
                config_file = _resolve_path(
                    config_file,
                    self.server.allowed_root
                )

            if log_content is None and os.path.isfile(log_file):
                if os.path.getsize(log_file) > MAX_LOG_FILE_SIZE:
                    raise RequestTooLarge(
                        "Log file is larger than the {} byte limit.".format(
                            MAX_LOG_FILE_SIZE
                        )
                    )

            config = load_config(config_file)

            if log_content is not None:
                result = analyze_log_lines(
                    log_content.splitlines(True),
                    allowlist=allowlist,
                    blocklist=blocklist,
                    config=config
                )
            else:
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
        except RequestTooLarge as error:
            self._send_json(413, {"error": str(error)})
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

    def __init__(
        self,
        server_address,
        handler_class,
        allowed_root=None,
        auth_token=None
    ):
        self.allowed_root = str(
            Path(allowed_root or os.getcwd()).resolve()
        )
        self.auth_token = auth_token
        super().__init__(server_address, handler_class)


def create_server(host="127.0.0.1", port=8080, allowed_root=None, auth_token=None):
    if allowed_root is None:
        allowed_root = os.getcwd()

    if auth_token is None:
        auth_token = os.environ.get("LOG_ANALYZER_API_TOKEN") or None

    if host.lower() not in LOCAL_HOSTS and not auth_token:
        raise ValueError(
            "Refusing to bind to non-local host '{}' without an API token. "
            "Set --token or LOG_ANALYZER_API_TOKEN.".format(host)
        )

    return AnalyzerHTTPServer(
        (host, port),
        AnalyzerAPIHandler,
        allowed_root=allowed_root,
        auth_token=auth_token
    )


def run_server(host="127.0.0.1", port=8080, allowed_root=None, auth_token=None):
    server = create_server(
        host,
        port,
        allowed_root=allowed_root,
        auth_token=auth_token
    )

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
    parser.add_argument(
        "--allowed-dir",
        default=None,
        help=(
            "Directory the API may read log and config files from "
            "(default: current directory)"
        )
    )
    parser.add_argument(
        "--token",
        default=None,
        help=(
            "Require this bearer token (default: "
            "LOG_ANALYZER_API_TOKEN environment variable)"
        )
    )

    args = parser.parse_args(argv)

    configure_logging(level="INFO")

    try:
        run_server(
            args.host,
            args.port,
            allowed_root=args.allowed_dir,
            auth_token=args.token
        )
    except ValueError as error:
        print("Error: {}".format(error), file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
