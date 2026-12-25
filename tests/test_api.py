import json
import threading
import urllib.error
import urllib.request

import pytest

from log_analyzer.api import create_server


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


def post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    return urllib.request.urlopen(request)


def write_attack_log(tmp_path):
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        "\n".join([
            '192.168.1.10 - - [11/Dec/2026:10:21:{:02d}] '
            '"POST /login HTTP/1.1" 401'.format(i * 5)
            for i in range(5)
        ]),
        encoding="utf-8"
    )
    return log_file


def test_api_health_endpoint(api_base_url):
    with urllib.request.urlopen(api_base_url + "/health") as response:
        assert response.status == 200
        payload = json.loads(response.read().decode("utf-8"))

    assert payload == {"status": "ok"}


def test_api_serves_web_page(api_base_url):
    with urllib.request.urlopen(api_base_url + "/") as response:
        assert response.status == 200
        assert "text/html" in response.headers["Content-Type"]
        page = response.read().decode("utf-8")

    assert "Log Analyzer" in page
    assert 'type="file"' in page
    assert "log_content" in page
    assert "/analyze" in page


def test_api_analyze_accepts_log_content(api_base_url):
    content = "\n".join([
        '192.168.1.10 - - [11/Dec/2026:10:21:{:02d}] '
        '"POST /login HTTP/1.1" 401'.format(i * 5)
        for i in range(5)
    ])

    with post_json(
        api_base_url + "/analyze",
        {"log_content": content}
    ) as response:
        assert response.status == 200
        payload = json.loads(response.read().decode("utf-8"))

    assert payload["total_lines"] == 5
    assert payload["total_alerts"] == 1
    assert payload["alerts"][0]["alert_type"] == "brute_force"


def test_api_accepts_log_content_in_csv_format(api_base_url):
    content = (
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200\n'
    )

    with post_json(
        api_base_url + "/analyze",
        {"log_content": content, "format": "csv"}
    ) as response:
        assert response.status == 200
        assert "text/csv" in response.headers["Content-Type"]


def test_api_rejects_both_log_file_and_log_content(api_base_url, tmp_path):
    log_file = write_attack_log(tmp_path)

    with pytest.raises(urllib.error.HTTPError) as error:
        post_json(
            api_base_url + "/analyze",
            {
                "log_file": str(log_file),
                "log_content": "192.168.1.10 - - [11/Dec/2026:10:21:10] "
            }
        )

    assert error.value.code == 400


@pytest.mark.parametrize("log_content", [123, None, "", "   ", ["line"]])
def test_api_rejects_invalid_log_content(api_base_url, log_content):
    with pytest.raises(urllib.error.HTTPError) as error:
        post_json(
            api_base_url + "/analyze",
            {"log_content": log_content}
        )

    assert error.value.code == 400


def test_api_analyze_returns_report(api_base_url, tmp_path):
    log_file = write_attack_log(tmp_path)

    with post_json(
        api_base_url + "/analyze",
        {"log_file": str(log_file)}
    ) as response:
        assert response.status == 200
        assert "application/json" in response.headers["Content-Type"]
        payload = json.loads(response.read().decode("utf-8"))

    assert payload["total_alerts"] == 1
    assert payload["alerts"][0]["alert_type"] == "brute_force"
    assert payload["total_correlations"] == 1
    assert payload["correlations"][0]["source_ip"] == "192.168.1.10"


def test_api_analyze_supports_filters_and_config(api_base_url, tmp_path):
    log_file = tmp_path / "mixed.log"
    config_file = tmp_path / "config.json"

    log_file.write_text(
        "\n".join([
            '192.168.1.10 - - [11/Dec/2026:10:21:10] '
            '"GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200',
            '192.168.1.20 - - [11/Dec/2026:10:21:11] '
            '"GET /search?q=<script>alert(1)</script> HTTP/1.1" 200'
        ]),
        encoding="utf-8"
    )
    config_file.write_text(
        '{"detectors": {"brute_force": {"threshold": 2}}}',
        encoding="utf-8"
    )

    with post_json(
        api_base_url + "/analyze",
        {
            "log_file": str(log_file),
            "config_file": str(config_file),
            "source_ips": ["192.168.1.10"],
            "alert_types": ["sql_injection"]
        }
    ) as response:
        payload = json.loads(response.read().decode("utf-8"))

    assert payload["total_alerts"] == 1
    assert payload["alerts"][0]["source_ip"] == "192.168.1.10"
    assert payload["alerts"][0]["alert_type"] == "sql_injection"


def test_api_analyze_supports_csv_and_html_formats(api_base_url, tmp_path):
    log_file = write_attack_log(tmp_path)

    with post_json(
        api_base_url + "/analyze",
        {"log_file": str(log_file), "format": "csv"}
    ) as response:
        assert "text/csv" in response.headers["Content-Type"]
        csv_output = response.read().decode("utf-8")

    assert "alert_type" in csv_output
    assert "brute_force" in csv_output

    with post_json(
        api_base_url + "/analyze",
        {"log_file": str(log_file), "format": "html"}
    ) as response:
        assert "text/html" in response.headers["Content-Type"]
        html_output = response.read().decode("utf-8")

    assert "<!DOCTYPE html>" in html_output
    assert "brute_force" in html_output


def test_api_handles_invalid_requests(api_base_url):
    with pytest.raises(urllib.error.HTTPError) as error:
        post_json(api_base_url + "/analyze", {})

    assert error.value.code == 400

    with pytest.raises(urllib.error.HTTPError) as error:
        post_json(
            api_base_url + "/analyze",
            {"log_file": "missing-file.log"}
        )

    assert error.value.code == 404

    request = urllib.request.Request(
        api_base_url + "/analyze",
        data=b"{not valid",
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request)

    assert error.value.code == 400

    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(api_base_url + "/unknown")

    assert error.value.code == 404
