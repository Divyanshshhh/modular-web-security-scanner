import socket
from datetime import datetime, timezone

import pytest

from websentinel.checks.ports import is_open, parse_ports, scan_ports
from websentinel.checks.tls import certificate_findings, days_until_expiry

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_parse_ports():
    assert parse_ports("80, 22,8000-8002") == [22, 80, 8000, 8001, 8002]


@pytest.mark.parametrize("bad", ["", "0", "70000", "9-1", "abc", "1-5000"])
def test_parse_ports_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        parse_ports(bad)


def test_detects_open_port_and_ignores_closed_one():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        open_port = listener.getsockname()[1]
        assert is_open("127.0.0.1", open_port, 1)
        found = scan_ports("127.0.0.1", [open_port], timeout=1)
        assert found and found[0].title.startswith(f"Open port {open_port}")
    assert not is_open("127.0.0.1", open_port, 0.5)


def test_unresolvable_host_is_handled():
    found = scan_ports("no-such-host.invalid", [80], timeout=0.5)
    assert found[0].title == "Host could not be resolved"


def test_days_until_expiry():
    assert days_until_expiry("Jan 31 00:00:00 2026 GMT", NOW) == 30


def test_certificate_thresholds():
    assert certificate_findings("u", "Jun 1 00:00:00 2026 GMT", NOW) == []
    soon = certificate_findings("u", "Jan 10 00:00:00 2026 GMT", NOW)
    assert soon[0].severity.name == "MEDIUM"
    expired = certificate_findings("u", "Dec 1 00:00:00 2025 GMT", NOW)
    assert expired[0].severity.name == "HIGH"
