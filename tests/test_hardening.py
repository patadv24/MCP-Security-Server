import logging

from src.security_mcp.intelligence import virustotal
from src.security_mcp.logging_config import configure_logging
from src.security_mcp.tools.indicator import analyze_indicator


def test_missing_api_key_fails_gracefully_in_request(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)

    result = virustotal.get_ip_report("8.8.8.8")

    assert result["success"] is False
    assert result["source"] == "VirusTotal"
    assert "VT_API_KEY" in result["error"]


def test_analyze_indicator_survives_missing_api_key(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)

    result = analyze_indicator("8.8.8.8", external_lookup=True)

    assert result["valid"] is True
    assert result["type"] == "ip"
    assert result["analysis"]["ip"] == "8.8.8.8"
    assert result["threat_intelligence"]["available"] is False
    assert "VT_API_KEY" in result["threat_intelligence"]["data"]["error"]


def test_request_error_logs_never_leak_ioc_or_url(monkeypatch, caplog):
    secret_domain = "internal-secret.corp.local"

    def fake_get(url, headers, timeout):
        raise virustotal.requests.ConnectionError(
            f"HTTPSConnectionPool host='www.virustotal.com' GET {url}"
        )

    monkeypatch.setenv("VT_API_KEY", "test-api-key")
    monkeypatch.setattr(virustotal.requests, "get", fake_get)

    with caplog.at_level(logging.WARNING, logger="src.security_mcp.intelligence.virustotal"):
        result = virustotal.get_domain_report(secret_domain)

    assert result["success"] is False
    assert secret_domain not in result["error"]
    assert secret_domain not in caplog.text
    assert "https://" not in caplog.text


def test_http_error_sanitizes_url_from_error_and_logs(monkeypatch, caplog):
    secret_hash = "5d41402abc4b2a76b9719d911017c592"

    class FakeResponse:
        status_code = 429
        reason = "Too Many Requests"

        def raise_for_status(self):
            raise virustotal.requests.HTTPError(
                f"429 Client Error: Too Many Requests for url: https://www.virustotal.com/api/v3/files/{secret_hash}",
                response=self,
            )

    monkeypatch.setenv("VT_API_KEY", "test-api-key")
    monkeypatch.setattr(virustotal.requests, "get", lambda url, headers, timeout: FakeResponse())

    with caplog.at_level(logging.WARNING, logger="src.security_mcp.intelligence.virustotal"):
        result = virustotal.get_hash_report(secret_hash)

    assert result["success"] is False
    assert "429" in result["error"]
    assert secret_hash not in result["error"]
    assert secret_hash not in caplog.text


def test_non_routable_ips_skip_external_lookup(monkeypatch):
    def fail_if_called(ip):
        raise AssertionError("Non-routable IP must never be sent to VirusTotal")

    monkeypatch.setattr("src.security_mcp.tools.indicator.get_ip_report", fail_if_called)

    for ip in ("10.0.0.1", "172.16.5.4", "192.168.1.10", "127.0.0.1", "169.254.169.254"):
        result = analyze_indicator(ip, external_lookup=True)
        assert result["valid"] is True
        assert result["type"] == "ip"
        assert result["threat_intelligence"]["available"] is False
        assert "non-routable" in result["threat_intelligence"]["data"]["error"]


def test_virustotal_cache_avoids_duplicate_requests(monkeypatch):
    calls = 0

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"data": {"attributes": {"reputation": 42}}}

    def fake_get(url, headers, timeout):
        nonlocal calls
        calls += 1
        return FakeResponse()

    monkeypatch.setenv("VT_API_KEY", "test-api-key")
    monkeypatch.setattr(virustotal.requests, "get", fake_get)

    first = virustotal.get_ip_report("8.8.8.8")
    second = virustotal.get_ip_report("8.8.8.8")

    assert first["success"] is True
    assert second["success"] is True
    assert calls == 1


def test_virustotal_cache_can_be_disabled(monkeypatch):
    calls = 0

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"data": {"attributes": {"reputation": 42}}}

    def fake_get(url, headers, timeout):
        nonlocal calls
        calls += 1
        return FakeResponse()

    monkeypatch.setenv("VT_API_KEY", "test-api-key")
    monkeypatch.setenv("VT_CACHE_TTL_SECONDS", "0")
    monkeypatch.setattr(virustotal.requests, "get", fake_get)

    virustotal.get_ip_report("8.8.8.8")
    virustotal.get_ip_report("8.8.8.8")

    assert calls == 2


def test_indicator_is_url_encoded_in_virustotal_request(monkeypatch):
    captured_urls = []

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"data": {"attributes": {}}}

    def fake_get(url, headers, timeout):
        captured_urls.append(url)
        return FakeResponse()

    monkeypatch.setenv("VT_API_KEY", "test-api-key")
    monkeypatch.setattr(virustotal.requests, "get", fake_get)

    virustotal.get_domain_report("../users/me")

    assert captured_urls[0].endswith("/domains/..%2Fusers%2Fme")


def test_extractors_handle_unexpected_payload_shapes():
    malformed = {"data": {"unexpected": True}}

    ip_intel = virustotal.extract_ip_intelligence(malformed)
    domain_intel = virustotal.extract_domain_intelligence(malformed)
    hash_intel = virustotal.extract_hash_intelligence(malformed)

    assert ip_intel["assessment"]["total_engines"] == 0
    assert domain_intel["assessment"]["total_engines"] == 0
    assert hash_intel["assessment"]["total_engines"] == 0


def test_analyze_indicator_rejects_oversized_and_non_string_inputs():
    oversized = analyze_indicator("a" * 600, external_lookup=False)
    non_string = analyze_indicator(12345, external_lookup=False)  # type: ignore[arg-type]

    assert oversized["valid"] is False
    assert "maximum length" in oversized["error"]
    assert non_string["valid"] is False
    assert "string" in non_string["error"]


def test_domain_indicator_is_offline_safe(monkeypatch):
    monkeypatch.setattr(
        "src.security_mcp.tools.investigation.resolve_dns",
        lambda domain: {
            "domain": domain,
            "valid": True,
            "ipv4": ["93.184.216.34"],
            "ipv6": [],
        },
    )

    result = analyze_indicator("example.com", external_lookup=False)

    assert result["valid"] is True
    assert result["type"] == "domain"
    assert result["threat_intelligence"]["available"] is False


def test_configure_logging_is_idempotent(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_MCP_LOG_DIR", str(tmp_path))
    package_logger = logging.getLogger("src.security_mcp")

    # Clear only our handlers before testing fresh attachment
    package_logger.handlers.clear()
    configure_logging()
    count_after_first = len(package_logger.handlers)
    configure_logging()
    count_after_second = len(package_logger.handlers)

    assert count_after_first == 1
    assert count_after_second == 1
    assert package_logger.propagate is False

    # Close handler so temp directory cleans cleanly on Windows
    for handler in list(package_logger.handlers):
        handler.close()
        package_logger.removeHandler(handler)
