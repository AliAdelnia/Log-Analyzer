
from src.log_analyzer.pipeline import analyze_log_file


def test_pipeline_detects_brute_force(tmp_path):
    log_file = tmp_path / "sample.log"

    log_file.write_text(
        "\n".join([
            '192.168.1.10 - - [11/Dec/2026:10:21:10] "POST /login HTTP/1.1" 401',
            '192.168.1.10 - - [11/Dec/2026:10:21:15] "POST /login HTTP/1.1" 401',
            '192.168.1.10 - - [11/Dec/2026:10:21:20] "POST /login HTTP/1.1" 401',
            '192.168.1.10 - - [11/Dec/2026:10:21:25] "POST /login HTTP/1.1" 401',
            '192.168.1.10 - - [11/Dec/2026:10:21:30] "POST /login HTTP/1.1" 401'
        ]),
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_events"] == 5
    assert result["malformed_lines"] == 0
    assert result["total_alerts"] == 1
    assert result["alerts"][0]["alert_type"] == "brute_force"
    assert result["risk_results"][0]["risk_score"] == 40


def test_pipeline_counts_malformed_lines(tmp_path):
    log_file = tmp_path / "invalid.log"

    log_file.write_text(
        "This is an invalid log line",
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_events"] == 0
    assert result["malformed_lines"] == 1
    assert result["total_alerts"] == 0
    assert result["risk_results"] == []


def test_pipeline_handles_invalid_utf8_bytes(tmp_path):
    log_file = tmp_path / "invalid_encoding.log"

    valid_line = (
        b'192.168.1.10 - - '
        b'[11/Dec/2026:10:21:10] '
        b'"GET /home HTTP/1.1" 200\n'
    )

    invalid_line = b'\xff\xfe\xfa\n'

    log_file.write_bytes(valid_line + invalid_line)

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 2
    assert result["total_events"] == 1
    assert result["malformed_lines"] == 1


def test_pipeline_counts_total_lines(tmp_path):
    log_file = tmp_path / "line_count.log"

    log_file.write_text(
        "\n".join([
            '192.168.1.10 - - [11/Dec/2026:10:21:10] "GET /home HTTP/1.1" 200',
            'Invalid log line',
            '192.168.1.20 - - [11/Dec/2026:10:21:20] "GET /admin HTTP/1.1" 404'
        ]),
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 3
    assert result["total_events"] == 2
    assert result["malformed_lines"] == 1


def test_pipeline_detects_empty_file(tmp_path):
    log_file = tmp_path / "empty.log"
    log_file.write_text("", encoding="utf-8")

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 0
    assert result["total_events"] == 0
    assert result["malformed_lines"] == 0
    assert result["malformed_percentage"] == 0.0
    assert result["empty_file"] is True
    assert result["no_valid_events"] is True


def test_pipeline_detects_no_valid_events(tmp_path):
    log_file = tmp_path / "invalid.log"
    log_file.write_text(
        "Invalid line 1\nInvalid line 2",
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 2
    assert result["total_events"] == 0
    assert result["malformed_lines"] == 2
    assert result["malformed_percentage"] == 100.0
    assert result["empty_file"] is False
    assert result["no_valid_events"] is True


def test_pipeline_calculates_malformed_percentage(tmp_path):
    log_file = tmp_path / "mixed.log"

    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] "GET /home HTTP/1.1" 200\n'
        'Invalid log line\n'
        '192.168.1.20 - - [11/Dec/2026:10:21:20] "GET /admin HTTP/1.1" 404',
        encoding="utf-8"
    )

    result = analyze_log_file(str(log_file))

    assert result["total_lines"] == 3
    assert result["total_events"] == 2
    assert result["malformed_lines"] == 1
    assert result["malformed_percentage"] == 33.33
    assert result["empty_file"] is False
    assert result["no_valid_events"] is False


def test_pipeline_detects_distributed_attack(tmp_path):
    log_file = tmp_path / "distributed.log"
    ips = ["192.168.1.10", "192.168.1.11", "192.168.1.12"]
    lines = []

    for i in range(20):
        lines.append(
            '{} - - [11/Dec/2026:10:{:02d}:{:02d}] '
            '"POST /login HTTP/1.1" 401'.format(
                ips[i % 3], i // 60, i % 60
            )
        )

    log_file.write_text("\n".join(lines), encoding="utf-8")

    result = analyze_log_file(str(log_file))

    distributed = [
        alert for alert in result["alerts"]
        if alert["alert_type"] == "distributed_brute_force"
    ]

    assert len(distributed) == 1
    assert distributed[0]["unique_ip_count"] == 3
    assert result["total_alerts"] == len(result["alerts"])
    assert all(
        risk["risk_score"] > 0 for risk in result["risk_results"]
    )


def test_pipeline_detects_http_attack_requests(tmp_path):
    log_file = tmp_path / "attacks.log"
    lines = [
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 '
        '"-" "Mozilla/5.0"',
        '192.168.1.11 - - [11/Dec/2026:10:21:11] '
        '"GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 '
        '"-" "Mozilla/5.0"',
        '192.168.1.12 - - [11/Dec/2026:10:21:12] '
        '"GET /download?file=../../etc/passwd HTTP/1.1" 200 '
        '"-" "sqlmap/1.7"'
    ]

    log_file.write_text("\n".join(lines), encoding="utf-8")

    result = analyze_log_file(str(log_file))
    alert_types = {alert["alert_type"] for alert in result["alerts"]}

    assert "sql_injection" in alert_types
    assert "xss" in alert_types
    assert "path_traversal" in alert_types
    assert "suspicious_user_agent" in alert_types
    assert result["malformed_lines"] == 0


def test_pipeline_allowlist_skips_trusted_ip(tmp_path):
    log_file = tmp_path / "allowlist.log"
    lines = [
        '192.168.1.10 - - [11/Dec/2026:10:21:{:02d}] '
        '"POST /login HTTP/1.1" 401'.format(i * 5)
        for i in range(5)
    ]
    log_file.write_text("\n".join(lines), encoding="utf-8")

    result = analyze_log_file(
        str(log_file),
        allowlist=["192.168.1.10"]
    )

    assert result["total_events"] == 5
    assert result["allowlisted_events"] == 5
    assert result["total_alerts"] == 0
    assert result["threats"] == []


def test_pipeline_blocklist_flags_ip(tmp_path):
    log_file = tmp_path / "blocklist.log"
    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200',
        encoding="utf-8"
    )

    result = analyze_log_file(
        str(log_file),
        blocklist=["192.168.1.10"]
    )

    alert_types = [
        alert["alert_type"] for alert in result["alerts"]
    ]

    assert "blocklisted_ip_activity" in alert_types
    assert result["risk_results"][0]["risk_score"] == 70
    assert result["risk_results"][0]["risk_level"] == "high"
    assert result["threats"][0]["severity"] == "high"


def test_pipeline_allowlist_overrides_blocklist(tmp_path):
    log_file = tmp_path / "both.log"
    log_file.write_text(
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET /home HTTP/1.1" 200',
        encoding="utf-8"
    )

    result = analyze_log_file(
        str(log_file),
        allowlist=["192.168.1.10"],
        blocklist=["192.168.1.10"]
    )

    assert result["allowlisted_events"] == 1
    assert result["total_alerts"] == 0
    assert result["risk_results"] == []


def test_pipeline_detects_ssh_authentication_attack(tmp_path):
    log_file = tmp_path / "auth.log"
    lines = [
        "Dec 16 10:21:{:02d} server sshd[1234]: "
        "Failed password for root from 192.168.1.15 port 51234 ssh2".format(
            i * 5
        )
        for i in range(5)
    ]
    lines.append(
        "Dec 16 10:21:30 server sshd[1234]: "
        "Accepted password for root from 192.168.1.15 port 51234 ssh2"
    )

    log_file.write_text("\n".join(lines), encoding="utf-8")

    result = analyze_log_file(str(log_file))
    alert_types = {alert["alert_type"] for alert in result["alerts"]}

    assert result["total_events"] == 6
    assert result["malformed_lines"] == 0
    assert "ssh_brute_force" in alert_types
    assert "ssh_login_after_failures" in alert_types

    risk = result["risk_results"][0]

    assert risk["source_ip"] == "192.168.1.15"
    assert risk["risk_score"] == 90
    assert risk["risk_level"] == "critical"

    threat = result["threats"][0]

    assert threat["source_ip"] == "192.168.1.15"
    assert threat["severity"] == "critical"
    assert set(threat["alert_types"]) == {
        "ssh_brute_force",
        "ssh_login_after_failures"
    }
    assert len(threat["evidence"]) > 0


def test_pipeline_uses_configured_thresholds(tmp_path):
    from src.log_analyzer.config import load_config

    log_file = tmp_path / "login.log"
    config_file = tmp_path / "config.json"

    log_file.write_text(
        "\n".join([
            '192.168.1.10 - - [11/Dec/2026:10:21:{:02d}] '
            '"POST /login HTTP/1.1" 401'.format(i * 5)
            for i in range(3)
        ]),
        encoding="utf-8"
    )
    config_file.write_text(
        '{"detectors": {"brute_force": {"threshold": 2}}}',
        encoding="utf-8"
    )

    result = analyze_log_file(
        str(log_file),
        config=load_config(str(config_file))
    )

    alert_types = [alert["alert_type"] for alert in result["alerts"]]

    assert "brute_force" in alert_types


def test_pipeline_correlates_multi_stage_attack_with_timeline(tmp_path):
    log_file = tmp_path / "multi_stage.log"
    lines = [
        '192.168.1.10 - - [11/Dec/2026:10:21:{:02d}] '
        '"POST /login HTTP/1.1" 401'.format(i * 5)
        for i in range(5)
    ]
    lines.extend([
        '192.168.1.10 - - [11/Dec/2026:10:21:35] '
        '"POST /login HTTP/1.1" 200',
        '192.168.1.10 - - [11/Dec/2026:10:21:40] '
        '"GET /search?q=1%27%20OR%20%271%27=%271 HTTP/1.1" 200'
    ])

    log_file.write_text("\n".join(lines), encoding="utf-8")

    result = analyze_log_file(str(log_file))

    assert result["total_correlations"] == len(result["correlations"])
    assert result["total_correlations"] >= 1

    chain = result["correlations"][0]

    assert chain["source_ip"] == "192.168.1.10"
    assert chain["is_multi_stage"] is True
    assert "credential_access" in chain["attack_stages"]
    assert "account_compromise" in chain["attack_stages"]
    assert "exploitation" in chain["attack_stages"]
    assert chain["alert_count"] >= 3
    assert chain["event_count"] >= 7
    assert any(item["kind"] == "event" for item in chain["timeline"])


def test_pipeline_uses_correlation_window_config(tmp_path):
    from src.log_analyzer.config import load_config

    log_file = tmp_path / "split.log"
    config_file = tmp_path / "config.json"

    log_file.write_text(
        "\n".join([
            '192.168.1.10 - - [11/Dec/2026:10:21:10] '
            '"GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200',
            '192.168.1.10 - - [11/Dec/2026:12:21:10] '
            '"GET /search?q=<script>alert(1)</script> HTTP/1.1" 200'
        ]),
        encoding="utf-8"
    )
    config_file.write_text(
        '{"correlation": {"window_seconds": 60}}',
        encoding="utf-8"
    )

    result = analyze_log_file(
        str(log_file),
        config=load_config(str(config_file))
    )

    assert len(result["correlations"]) == 2
    assert all(
        chain["is_multi_stage"] is False
        for chain in result["correlations"]
    )
