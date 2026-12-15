import pytest
from app.scanner.safety import UnsafeTargetError, is_public_ip, normalise_url, resolve_public


def test_normalise_adds_https():
    assert normalise_url("example.com") == "https://example.com"


@pytest.mark.parametrize("bad", ["", "   ", "ftp://example.com", "file:///etc/passwd",
                                 "https://user:pw@example.com", "https://example.com:22",
                                 "http://", "javascript:alert(1)"])
def test_invalid_urls_rejected(bad):
    with pytest.raises(UnsafeTargetError):
        normalise_url(bad)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
                                "169.254.169.254", "::1", "::ffff:127.0.0.1", "0.0.0.0"])
def test_private_ips_blocked(ip):
    assert not is_public_ip(ip)


def test_public_ip_allowed():
    assert is_public_ip("8.8.8.8")


def test_localhost_and_ip_literals_blocked():
    for host in ("localhost", "127.0.0.1", "10.1.2.3"):
        with pytest.raises(UnsafeTargetError):
            resolve_public(host)