import pytest

from src.security_mcp.intelligence import virustotal


@pytest.fixture(autouse=True)
def _reset_virustotal_state(monkeypatch):
    """Keep every unit test isolated from shared cache and rate-limit state."""
    virustotal.clear_cache()
    virustotal.reset_rate_limiter()
    monkeypatch.setenv("VT_MIN_INTERVAL_SECONDS", "0")
    monkeypatch.setenv("VT_CACHE_TTL_SECONDS", "300")
    yield
    virustotal.clear_cache()
    virustotal.reset_rate_limiter()
