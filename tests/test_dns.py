import socket

from src.security_mcp.tools.dns import resolve_dns


def test_valid_domain(monkeypatch):
    def fake_getaddrinfo(domain, port, family, socktype):
        assert domain == "example.com"
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    result = resolve_dns("example.com")

    assert result["valid"] is True
    assert result["domain"] == "example.com"
    assert result["ipv4"] == ["93.184.216.34"]
    assert result["ipv6"] == ["2606:2800:220:1:248:1893:25c8:1946"]


def test_invalid_domain(monkeypatch):
    def fake_getaddrinfo(domain, port, family, socktype):
        raise socket.gaierror("name resolution failed")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    result = resolve_dns("this-domain-definitely-does-not-exist-12345.com")

    assert result["valid"] is False
    assert "error" in result


def test_empty_domain():
    result = resolve_dns("   ")

    assert result["valid"] is False
    assert "error" in result
