from src.log_analyzer.parser import parse_ssh_log_line


def test_parse_ssh_failed_password():
    line = (
        "Dec 16 10:21:10 server sshd[1234]: "
        "Failed password for root from 192.168.1.15 port 51234 ssh2\n"
    )

    result = parse_ssh_log_line(line)

    assert result is not None
    assert result["ip"] == "192.168.1.15"
    assert result["user"] == "root"
    assert result["status_code"] == 401
    assert result["timestamp"].month == 12
    assert result["timestamp"].day == 16


def test_parse_ssh_failed_password_invalid_user():
    line = (
        "Dec 16 10:21:10 server sshd[1234]: "
        "Failed password for invalid user admin from 192.168.1.15 "
        "port 51234 ssh2\n"
    )

    result = parse_ssh_log_line(line)

    assert result is not None
    assert result["user"] == "admin"
    assert result["ip"] == "192.168.1.15"
    assert result["status_code"] == 401


def test_parse_ssh_accepted_password():
    line = (
        "Dec 16 10:21:10 server sshd[1234]: "
        "Accepted publickey for deploy from 2001:db8::1 port 51234 ssh2\n"
    )

    result = parse_ssh_log_line(line)

    assert result is not None
    assert result["ip"] == "2001:db8::1"
    assert result["user"] == "deploy"
    assert result["status_code"] == 200


def test_parse_ssh_irrelevant_message():
    line = (
        "Dec 16 10:21:10 server sshd[1234]: "
        "Accepted publickey for deploy from 10.0.0.1 port 22 ssh2: RSA SHA256:x\n"
    )

    result = parse_ssh_log_line(line)

    assert result is not None
    assert result["status_code"] == 200


def test_parse_ssh_connection_closed_is_ignored():
    line = (
        "Dec 16 10:21:10 server sshd[1234]: "
        "Connection closed by authenticating user root 192.168.1.15 "
        "port 51234 [preauth]\n"
    )

    result = parse_ssh_log_line(line)

    assert result is None


def test_parse_ssh_invalid_ip_is_ignored():
    line = (
        "Dec 16 10:21:10 server sshd[1234]: "
        "Failed password for root from 999.999.999.999 port 51234 ssh2\n"
    )

    result = parse_ssh_log_line(line)

    assert result is None


def test_parse_http_log_is_not_ssh():
    line = (
        '192.168.1.10 - - [11/Dec/2026:10:21:10] '
        '"GET / HTTP/1.1" 200\n'
    )

    result = parse_ssh_log_line(line)

    assert result is None
