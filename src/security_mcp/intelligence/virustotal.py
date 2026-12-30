import logging
import os
import threading
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import quote

import requests
from dotenv import load_dotenv

logger = logging.getLogger(__name__)

load_dotenv()

VT_BASE_URL = "https://www.virustotal.com/api/v3"
DEFAULT_TIMEOUT_SECONDS = 10
DEFAULT_CACHE_TTL_SECONDS = 300
DEFAULT_CACHE_MAX_SIZE = 256
DEFAULT_MIN_INTERVAL_SECONDS = 0.0

_cache_lock = threading.Lock()
_cache: OrderedDict[tuple[str, str], tuple[float, dict[str, Any]]] = OrderedDict()

_rate_lock = threading.Lock()
_last_request_time = 0.0


def clear_cache() -> None:
    """Clear the in-memory VirusTotal response cache."""
    with _cache_lock:
        _cache.clear()


def reset_rate_limiter() -> None:
    """Reset the in-memory rate-limit timestamp."""
    global _last_request_time
    with _rate_lock:
        _last_request_time = 0.0


def _get_float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
        return max(0.0, value)
    except ValueError:
        return default


def _get_cache_entry(key: tuple[str, str]) -> dict[str, Any] | None:
    ttl = _get_float_env("VT_CACHE_TTL_SECONDS", DEFAULT_CACHE_TTL_SECONDS)
    if ttl <= 0:
        return None
    now = time.monotonic()
    with _cache_lock:
        entry = _cache.get(key)
        if entry is None:
            return None
        expires_at, payload = entry
        if now >= expires_at:
            del _cache[key]
            return None
        _cache.move_to_end(key)
        return payload


def _store_cache_entry(key: tuple[str, str], payload: dict[str, Any]) -> None:
    ttl = _get_float_env("VT_CACHE_TTL_SECONDS", DEFAULT_CACHE_TTL_SECONDS)
    if ttl <= 0:
        return
    expires_at = time.monotonic() + ttl
    with _cache_lock:
        _cache[key] = (expires_at, payload)
        _cache.move_to_end(key)
        while len(_cache) > DEFAULT_CACHE_MAX_SIZE:
            _cache.popitem(last=False)


def _apply_rate_limit() -> None:
    global _last_request_time
    min_interval = _get_float_env(
        "VT_MIN_INTERVAL_SECONDS",
        DEFAULT_MIN_INTERVAL_SECONDS,
    )
    if min_interval <= 0:
        return
    with _rate_lock:
        now = time.monotonic()
        elapsed = now - _last_request_time
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        _last_request_time = time.monotonic()


def get_api_key() -> str:
    """Retrieve the VirusTotal API key from environment variables."""
    api_key = os.getenv("VT_API_KEY")

    if not api_key or not api_key.strip():
        raise RuntimeError("VT_API_KEY is not configured.")

    return api_key.strip()


def _sanitize_error(error: Exception) -> str:
    """Build a descriptive error string without leaking full URLs or IOCs."""
    if isinstance(error, requests.HTTPError):
        response = getattr(error, "response", None)
        if response is not None and getattr(response, "status_code", None):
            reason = getattr(response, "reason", "") or "HTTP Error"
            return f"HTTP {response.status_code}: {reason}"
        message = str(error)
        return message.split(" for url:", 1)[0]
    if isinstance(error, requests.Timeout):
        return "Request timed out"
    if isinstance(error, requests.ConnectionError):
        return "Connection error contacting VirusTotal"
    return f"{type(error).__name__} contacting VirusTotal"


def _request_report(endpoint: str, indicator: str, label: str) -> dict[str, Any]:
    """Request a VirusTotal report for an indicator with safe error handling."""
    cleaned_indicator = indicator.strip()
    if not cleaned_indicator:
        return {
            "success": False,
            "source": "VirusTotal",
            "indicator": indicator,
            "error": "Indicator cannot be empty",
        }

    cache_key = (endpoint, cleaned_indicator)
    cached = _get_cache_entry(cache_key)
    if cached is not None:
        logger.info("VirusTotal %s cache hit", label)
        return cached

    try:
        api_key = get_api_key()
    except RuntimeError as error:
        logger.warning("VirusTotal %s lookup skipped: API key missing", label)
        return {
            "success": False,
            "source": "VirusTotal",
            "indicator": cleaned_indicator,
            "error": str(error),
        }

    encoded_indicator = quote(cleaned_indicator, safe="")
    url = f"{VT_BASE_URL}/{endpoint}/{encoded_indicator}"

    headers = {
        "x-apikey": api_key,
        "accept": "application/json",
    }

    _apply_rate_limit()

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )

        response.raise_for_status()
        data = response.json()

        logger.info("VirusTotal %s lookup completed", label)

        result = {
            "success": True,
            "source": "VirusTotal",
            "indicator": cleaned_indicator,
            "data": data,
        }
        _store_cache_entry(cache_key, result)
        return result

    except requests.RequestException as error:
        status_code = getattr(getattr(error, "response", None), "status_code", None)
        if status_code is not None:
            logger.warning(
                "VirusTotal %s lookup failed: %s (status=%s)",
                label,
                type(error).__name__,
                status_code,
            )
        else:
            logger.warning(
                "VirusTotal %s lookup failed: %s",
                label,
                type(error).__name__,
            )

        return {
            "success": False,
            "source": "VirusTotal",
            "indicator": cleaned_indicator,
            "error": _sanitize_error(error),
        }

    except ValueError:
        logger.warning("VirusTotal %s returned invalid JSON", label)

        return {
            "success": False,
            "source": "VirusTotal",
            "indicator": cleaned_indicator,
            "error": "VirusTotal returned invalid JSON",
        }


def get_ip_report(ip: str) -> dict[str, Any]:
    """Retrieve a VirusTotal report for an IP address."""
    return _request_report("ip_addresses", ip, "IP")


def get_domain_report(domain: str) -> dict[str, Any]:
    """Retrieve a VirusTotal report for a domain."""
    return _request_report("domains", domain, "domain")


def get_hash_report(hash_value: str) -> dict[str, Any]:
    """Retrieve a VirusTotal report for a file hash."""
    return _request_report("files", hash_value, "hash")


def build_assessment(analysis_stats: dict[str, Any]) -> dict[str, Any]:
    """Build normalized assessment metrics from VirusTotal statistics."""
    malicious = analysis_stats.get("malicious", 0)
    suspicious = analysis_stats.get("suspicious", 0)
    harmless = analysis_stats.get("harmless", 0)
    undetected = analysis_stats.get("undetected", 0)
    timeout = analysis_stats.get("timeout", 0)

    total_engines = malicious + suspicious + harmless + undetected + timeout
    detection_ratio = (
        (malicious + suspicious) / total_engines
        if total_engines
        else 0.0
    )

    return {
        "malicious_detections": malicious,
        "suspicious_detections": suspicious,
        "harmless_detections": harmless,
        "undetected_detections": undetected,
        "timeout_detections": timeout,
        "total_engines": total_engines,
        "detection_ratio": round(detection_ratio, 4),
    }


def _extract_attributes(report: dict[str, Any]) -> dict[str, Any]:
    """Safely extract the attributes object from a VirusTotal API payload."""
    outer = report.get("data")
    if not isinstance(outer, dict):
        return {}
    inner = outer.get("data")
    if not isinstance(inner, dict):
        return {}
    attributes = inner.get("attributes")
    return attributes if isinstance(attributes, dict) else {}


def _extract_stats_and_assessment(
    attributes: dict[str, Any],
) -> tuple[dict[str, int], dict[str, Any]]:
    raw_stats = attributes.get("last_analysis_stats")
    stats = raw_stats if isinstance(raw_stats, dict) else {}
    normalized_stats = {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "timeout": stats.get("timeout", 0),
    }
    return normalized_stats, build_assessment(normalized_stats)


def extract_ip_intelligence(report: dict[str, Any]) -> dict[str, Any]:
    """Extract useful security intelligence from a VirusTotal IP report."""
    attributes = _extract_attributes(report)
    analysis_stats, assessment = _extract_stats_and_assessment(attributes)

    return {
        "reputation": attributes.get("reputation"),
        "country": attributes.get("country"),
        "continent": attributes.get("continent"),
        "asn": attributes.get("asn"),
        "as_owner": attributes.get("as_owner"),
        "network": attributes.get("network"),
        "regional_internet_registry": attributes.get(
            "regional_internet_registry"
        ),
        "analysis_stats": analysis_stats,
        "assessment": assessment,
        "last_analysis_date": attributes.get("last_analysis_date"),
        "tags": attributes.get("tags", []),
    }


def extract_domain_intelligence(report: dict[str, Any]) -> dict[str, Any]:
    """Extract useful security intelligence from a VirusTotal domain report."""
    attributes = _extract_attributes(report)
    analysis_stats, assessment = _extract_stats_and_assessment(attributes)

    return {
        "reputation": attributes.get("reputation"),
        "categories": attributes.get("categories", {}),
        "registrar": attributes.get("registrar"),
        "creation_date": attributes.get("creation_date"),
        "first_seen_date": attributes.get("first_seen_date"),
        "jarm": attributes.get("jarm"),
        "analysis_stats": analysis_stats,
        "assessment": assessment,
        "last_analysis_date": attributes.get("last_analysis_date"),
        "tags": attributes.get("tags", []),
        "whois_date": attributes.get("whois_date"),
    }


def extract_hash_intelligence(report: dict[str, Any]) -> dict[str, Any]:
    """Extract useful security intelligence from a VirusTotal hash report."""
    attributes = _extract_attributes(report)
    analysis_stats, assessment = _extract_stats_and_assessment(attributes)

    return {
        "md5": attributes.get("md5"),
        "sha1": attributes.get("sha1"),
        "sha256": attributes.get("sha256"),
        "reputation": attributes.get("reputation"),
        "size": attributes.get("size"),
        "type_description": attributes.get("type_description"),
        "magic": attributes.get("magic"),
        "first_submission_date": attributes.get("first_submission_date"),
        "last_analysis_date": attributes.get("last_analysis_date"),
        "analysis_stats": analysis_stats,
        "assessment": assessment,
        "tags": attributes.get("tags", []),
    }
