import json
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import pytest

import log_analyzer.api as api_module
from log_analyzer.api import MAX_BODY_SIZE, create_server


def post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    return urllib.request.urlopen(request)
from log_analyzer.pipeline import analyze_log_file
from log_analyzer.reporters import format_html_report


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
def api_base_url(tmp_path):
    server = create_server(port=0, allowed_root=str(tmp_path))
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


def test_api_rejects_log_file_outside_allowed_directory(api_base_url):
    request = urllib.request.Request(
        api_base_url + "/analyze",
        data=json.dumps({"log_file": str(ATTACK_LOG)}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request)

    assert error.value.code == 403


def test_api_rejects_path_traversal(api_base_url):
    request = urllib.request.Request(
        api_base_url + "/analyze",
        data=json.dumps({
            "log_file": "../outside.log"
        }).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request)

    assert error.value.code == 403


def test_api_requires_bearer_token_when_configured(tmp_path):
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )

    server = create_server(
        port=0,
        allowed_root=str(tmp_path),
        auth_token="secret-token"
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    url = "http://{}:{}/analyze".format(host, port)

    try:
        body = json.dumps({"log_file": str(log_file)}).encode("utf-8")

        request = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST"
        )

        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request)

        assert error.value.code == 401

        request = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer secret-token"
            },
            method="POST"
        )

        with urllib.request.urlopen(request) as response:
            assert response.status == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _raw_request(base_url, data):
    parsed = urlparse(base_url)

    with socket.create_connection((parsed.hostname, parsed.port), timeout=5) as sock:
        sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
        chunks = []

        while True:
            chunk = sock.recv(4096)

            if not chunk:
                break

            chunks.append(chunk)

    return b"".join(chunks)


def _post_bytes(base_url, data):
    request = urllib.request.Request(
        base_url + "/analyze",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    return urllib.request.urlopen(request)


def test_api_rejects_too_large_body(api_base_url):
    body = b"{" + b" " * MAX_BODY_SIZE + b"}"

    with pytest.raises(urllib.error.HTTPError) as error:
        _post_bytes(api_base_url, body)

    assert error.value.code == 413


def test_api_rejects_huge_declared_content_length(api_base_url):
    response = _raw_request(
        api_base_url,
        b"POST /analyze HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Length: 999999999\r\n"
        b"\r\n"
    )

    assert response.startswith(b"HTTP/1.")
    assert b" 413 " in response.split(b"\r\n", 1)[0]


def test_api_rejects_negative_content_length(api_base_url):
    response = _raw_request(
        api_base_url,
        b"POST /analyze HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Length: -5\r\n"
        b"\r\n"
    )

    assert response.startswith(b"HTTP/1.")
    assert b" 400 " in response.split(b"\r\n", 1)[0]


def test_api_rejects_missing_content_length(api_base_url):
    response = _raw_request(
        api_base_url,
        b"POST /analyze HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"\r\n"
    )

    assert response.startswith(b"HTTP/1.")
    assert b" 411 " in response.split(b"\r\n", 1)[0]


def test_api_rejects_empty_body(api_base_url):
    with pytest.raises(urllib.error.HTTPError) as error:
        _post_bytes(api_base_url, b"")

    assert error.value.code == 400


def test_api_rejects_invalid_min_severity(api_base_url, tmp_path):
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )

    with pytest.raises(urllib.error.HTTPError) as error:
        post_json(
            api_base_url + "/analyze",
            {"log_file": str(log_file), "min_severity": "extreme"}
        )

    assert error.value.code == 400


@pytest.mark.parametrize(
    "field",
    ["allowlist", "blocklist", "source_ips", "alert_types"]
)
@pytest.mark.parametrize(
    "bad_value",
    [[123], [None], [{"ip": "192.168.1.1"}], [""], ["  "], ["192.168.1.1", 5]]
)
def test_api_rejects_invalid_list_items(api_base_url, tmp_path, field, bad_value):
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )

    with pytest.raises(urllib.error.HTTPError) as error:
        post_json(
            api_base_url + "/analyze",
            {"log_file": str(log_file), field: bad_value}
        )

    assert error.value.code == 400


def test_api_accepts_valid_list_items(api_base_url, tmp_path):
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )

    with post_json(
        api_base_url + "/analyze",
        {
            "log_file": str(log_file),
            "allowlist": ["10.0.0.1"],
            "source_ips": [" 192.168.1.10 "]
        }
    ) as response:
        assert response.status == 200


def test_api_rejects_oversized_log_file(api_base_url, tmp_path, monkeypatch):
    monkeypatch.setattr(api_module, "MAX_LOG_FILE_SIZE", 10)
    log_file = tmp_path / "big.log"
    log_file.write_text("x" * 100, encoding="utf-8")

    with pytest.raises(urllib.error.HTTPError) as error:
        post_json(api_base_url + "/analyze", {"log_file": str(log_file)})

    assert error.value.code == 413


def test_api_rejects_symlink_outside_allowed_directory(api_base_url, tmp_path):
    outside = tmp_path.parent / "outside-symlink-target.log"
    outside.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n',
        encoding="utf-8"
    )
    link = tmp_path / "link.log"

    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are not available on this system.")

    with pytest.raises(urllib.error.HTTPError) as error:
        post_json(api_base_url + "/analyze", {"log_file": str(link)})

    assert error.value.code == 403


def test_api_rejects_huge_header(api_base_url):
    response = _raw_request(
        api_base_url,
        b"POST /analyze HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"X-Large: " + b"a" * 100000 + b"\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )

    # Python 3.9+ returns 431; Python 3.8 returns 400. A closed
    # connection with no response is also acceptable.
    if response:
        status_line = response.split(b"\r\n", 1)[0]
        assert b" 400 " in status_line or b" 431 " in status_line


def test_create_server_requires_token_for_non_local_host():
    with pytest.raises(ValueError):
        create_server(host="0.0.0.0", port=0, auth_token=None)
