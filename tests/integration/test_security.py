import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from src.log_analyzer.api import create_server
from src.log_analyzer.pipeline import analyze_log_file
from src.log_analyzer.reporters import format_html_report


PROJECT_ROOT = Path(__file__).resolve().parents[2]
ATTACK_LOG = PROJECT_ROOT / "datasets" / "attack.log"


def test_html_report_escapes_alert_evidence_from_log():
    result = analyze_log_file(str(ATTACK_LOG))
    html_report = format_html_report(result)

    assert "<script>alert(1)</script>" not in html_report
    assert "&lt;script&gt;" in html_report


def test_invalid_bytes_and_null_content_do_not_crash_analysis(tmp_path):
    log_file = tmp_path / "binary.log"

    log_file.write_bytes(
        b'192.168.1.10 - - [11/Dec/2026:10:21:10] '
        b'"GET /home HTTP/1.1" 200\n'
        b'\xff\xfe\x00\n'
        b'broken line\n'
    )

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 3
    assert result["total_events"] == 1
    assert result["malformed_lines"] == 2
    assert result["empty_file"] is False


@pytest.fixture
def api_base_url():
    server = create_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    host, port = server.server_address
    base_url = "http://{}:{}".format(host, port)

    yield base_url

    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def test_api_rejects_non_object_json(api_base_url):
    request = urllib.request.Request(
        api_base_url + "/analyze",
        data=json.dumps(["not", "an", "object"]).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request)

    assert error.value.code == 400


def test_api_rejects_unknown_report_format(api_base_url):
    request = urllib.request.Request(
        api_base_url + "/analyze",
        data=json.dumps({
            "log_file": str(ATTACK_LOG),
            "format": "pdf"
        }).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request)

    assert error.value.code == 400
