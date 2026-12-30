from src.security_mcp.tools.investigation import investigate_domain


def test_domain_investigation(monkeypatch):
    monkeypatch.setattr(
        "src.security_mcp.tools.investigation.resolve_dns",
        lambda domain: {
            "domain": domain,
            "valid": True,
            "ipv4": ["93.184.216.34"],
            "ipv6": ["2606:2800:220:1:248:1893:25c8:1946"],
        },
    )

    result = investigate_domain("example.com")

    assert result["valid"] is True
    assert result["domain"] == "example.com"
    assert len(result["ip_analysis"]) == 2

    for analysis in result["ip_analysis"]:
        assert analysis["valid"] is True
        assert "version" in analysis
        assert "private" in analysis


def test_invalid_domain_investigation(monkeypatch):
    monkeypatch.setattr(
        "src.security_mcp.tools.investigation.resolve_dns",
        lambda domain: {
            "domain": domain,
            "valid": False,
            "error": "DNS resolution failed: gaierror",
        },
    )

    result = investigate_domain(
        "this-domain-definitely-does-not-exist-12345.com"
    )

    assert result["valid"] is False
    assert result["ip_analysis"] == []
