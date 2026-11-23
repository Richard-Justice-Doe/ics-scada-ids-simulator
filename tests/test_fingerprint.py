"""Product/version identification, device type and maker (scanner/fingerprint.py),
and the offline built-in vulnerability checks (scanner/signatures.py)."""
import pytest

from scanner.fingerprint import guess_type, identify, mac_vendor, parse_http, parse_mysql_greeting
from scanner.signatures import builtin_matches


@pytest.mark.parametrize("text,product,version", [
    ("SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7", "OpenSSH", "7.4p1"),
    ("SSH-2.0-OpenSSH_9.6p1", "OpenSSH", "9.6p1"),
    ("SSH-2.0-dropbear_2019.78", "Dropbear SSH", "2019.78"),
    ("220 (vsFTPd 2.3.4)", "vsftpd", "2.3.4"),
    ("220 ProFTPD 1.3.5 Server (Debian)", "ProFTPD", "1.3.5"),
    ("220 mail.example.com ESMTP Exim 4.89 Tue, 01 Jan", "Exim", "4.89"),
    ("Apache/2.4.29 (Ubuntu)", "Apache HTTP Server", "2.4.29"),
    ("Apache", "Apache HTTP Server", None),
    ("nginx/1.18.0 (Ubuntu)", "nginx", "1.18.0"),
    ("Microsoft-IIS/10.0", "Microsoft IIS", "10.0"),
    ("GoAhead-Webs", "GoAhead web server", None),
    ("lighttpd/1.4.59", "lighttpd", "1.4.59"),
])
def test_identify(text, product, version):
    found = identify(text)
    assert found["product"] == product and found["version"] == version
    assert bool(found["cpes"]) == bool(version)


def test_identify_cpe_format():
    assert identify("nginx/1.18.0")["cpes"] == ["cpe:2.3:a:f5:nginx:1.18.0", "cpe:2.3:a:nginx:nginx:1.18.0"]


@pytest.mark.parametrize("text", ["Apache-Coyote/1.1", "220 Welcome", "", None])
def test_identify_unknown(text):
    assert identify(text) is None


def test_mysql_and_mariadb_greetings():
    mysql = parse_mysql_greeting(b"\x4a\x00\x00\x00\x0a" + b"5.7.33-log\x00" + b"\x01" * 20)
    assert mysql["product"] == "MySQL" and mysql["version"] == "5.7.33"
    assert mysql["cpes"] == ["cpe:2.3:a:oracle:mysql:5.7.33"]
    maria = parse_mysql_greeting(b"\x4a\x00\x00\x00\x0a" + b"5.5.5-10.4.12-MariaDB-1:10.4.12\x00")
    assert maria["product"] == "MariaDB" and maria["version"] == "10.4.12"
    assert parse_mysql_greeting(b"garbage") is None


def test_parse_http():
    raw = b"HTTP/1.1 401 Unauthorized\r\nServer: GoAhead-Webs\r\nWWW-Authenticate: Basic realm=\"x\"\r\n\r\n"
    http = parse_http(raw)
    assert http["server"] == "GoAhead-Webs" and http["auth"] == "Basic" and http["status"].startswith("HTTP/1.1 401")
    assert parse_http(b"SSH-2.0-OpenSSH") is None


def test_mac_vendor():
    assert "Locally administered" in mac_vendor("02:42:ac:1c:00:0a", None)
    assert mac_vendor("00:0c:29:aa:bb:cc", {"000C29": "VMware, Inc."}) == "VMware, Inc."
    assert mac_vendor("00:0c:29:aa:bb:cc", None) is None
    assert mac_vendor(None, {}) is None


@pytest.mark.parametrize("ports,expected", [
    ({502, 80}, "Industrial controller"),
    ({9100, 80}, "Printer"),
    ({554}, "Camera"),
    ({3389}, "Windows"),
    ({135, 445}, "Windows"),
    ({22}, "Linux/Unix"),
    ({80}, "Web-managed"),
    (set(), "no common services"),
])
def test_guess_type(ports, expected):
    assert expected in guess_type(ports, {})


@pytest.mark.parametrize("product,version,ids", [
    ("vsftpd", "2.3.4", {"CVE-2011-2523"}),
    ("vsftpd", "3.0.3", set()),
    ("apache_httpd", "2.4.49", {"CVE-2021-41773", "CVE-2021-42013"}),
    ("apache_httpd", "2.4.50", {"CVE-2021-42013"}),
    ("apache_httpd", "2.4.51", set()),
    ("openssh", "7.4p1", {"CVE-2018-15473"}),
    ("openssh", "8.9p1", {"CVE-2024-6387"}),
    ("openssh", "9.8p1", set()),
    ("nginx", "1.18.0", {"CVE-2021-23017"}),
    ("exim", "4.89", {"CVE-2019-10149"}),
    ("iis", "6.0", {"CVE-2017-7269"}),
    ("iis", "10.0", set()),
    (None, "1.0", set()),
    ("openssh", None, set()),
])
def test_builtin_checks(product, version, ids):
    assert {r["id"] for r in builtin_matches(product, version)} == ids
