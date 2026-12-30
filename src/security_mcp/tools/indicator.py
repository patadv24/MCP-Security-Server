import ipaddress
import logging
import re
from collections.abc import Callable
from typing import Any

from src.security_mcp.intelligence.virustotal import (
    extract_domain_intelligence,
    extract_hash_intelligence,
    extract_ip_intelligence,
    get_domain_report,
    get_hash_report,
    get_ip_report,
)
from src.security_mcp.tools.hash import analyze_hash
from src.security_mcp.tools.investigation import investigate_domain
from src.security_mcp.tools.ip import analyze_ip

logger = logging.getLogger(__name__)

MAX_INDICATOR_LENGTH = 512


def is_valid_domain(domain: str) -> bool:
    """Validate the basic syntax of a domain name."""
    if len(domain) > 253 or "." not in domain:
        return False

    labels = domain.rstrip(".").split(".")
    if len(labels) < 2:
        return False

    for label in labels:
        if not 1 <= len(label) <= 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[A-Za-z0-9-]+", label):
            return False

    return True


def _unavailable_threat_intelligence(reason: str) -> dict[str, Any]:
    """Return a consistent unavailable threat-intelligence result."""
    return {
        "source": "VirusTotal",
        "available": False,
        "data": {
            "error": reason,
        },
    }


def _enrich_indicator(
    value: str,
    external_lookup: bool,
    fetcher: Callable[[str], dict[str, Any]],
    extractor: Callable[[dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    """Run optional VirusTotal enrichment and normalize the response."""
    if not external_lookup:
        return _unavailable_threat_intelligence(
            "External threat intelligence lookup disabled"
        )

    vt_report = fetcher(value)
    if vt_report.get("success"):
        return {
            "source": "VirusTotal",
            "available": True,
            "data": extractor(vt_report),
        }

    return _unavailable_threat_intelligence(
        vt_report.get("error", "VirusTotal lookup failed")
    )


def _is_non_routable_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True for private, loopback, multicast, link-local, or reserved IPs."""
    return (
        address.is_private
        or address.is_loopback
        or address.is_multicast
        or address.is_link_local
        or address.is_reserved
        or address.is_unspecified
    )


def analyze_indicator(
    indicator: str,
    external_lookup: bool = True,
) -> dict[str, Any]:
    """
    Classify an indicator (IP, hash, or domain) and perform local analysis.

    VirusTotal enrichment can be disabled with ``external_lookup=False``.
    Non-routable IPs (private, loopback, multicast, link-local, reserved) are
    never submitted externally.
    """
    if not isinstance(indicator, str):
        return {
            "valid": False,
            "type": "unknown",
            "indicator": "",
            "error": "Indicator must be a string",
        }

    value = indicator.strip()

    if not value:
        return {
            "valid": False,
            "type": "unknown",
            "indicator": value,
            "error": "Indicator cannot be empty",
        }

    if len(value) > MAX_INDICATOR_LENGTH:
        return {
            "valid": False,
            "type": "unknown",
            "indicator": "",
            "error": f"Indicator exceeds maximum length of {MAX_INDICATOR_LENGTH} characters",
        }

    # IP address
    try:
        address = ipaddress.ip_address(value)
        normalized_value = str(address)
        local_analysis = analyze_ip(normalized_value)

        if external_lookup and _is_non_routable_ip(address):
            threat_intelligence = _unavailable_threat_intelligence(
                "Skipped external lookup for non-routable IP address"
            )
        else:
            threat_intelligence = _enrich_indicator(
                normalized_value,
                external_lookup,
                get_ip_report,
                extract_ip_intelligence,
            )

        logger.info("Indicator classified as IP")

        return {
            "valid": True,
            "type": "ip",
            "indicator": normalized_value,
            "analysis": local_analysis,
            "threat_intelligence": threat_intelligence,
        }
    except ValueError:
        pass

    # Cryptographic file hash
    normalized_hash = value.lower()
    hash_analysis = analyze_hash(normalized_hash)

    if hash_analysis.get("valid_hex") and hash_analysis.get("possible_algorithm"):
        threat_intelligence = _enrich_indicator(
            normalized_hash,
            external_lookup,
            get_hash_report,
            extract_hash_intelligence,
        )

        logger.info("Indicator classified as hash")

        return {
            "valid": True,
            "type": "hash",
            "indicator": normalized_hash,
            "analysis": hash_analysis,
            "threat_intelligence": threat_intelligence,
        }

    # Domain name
    normalized_domain = value.rstrip(".").lower()

    if is_valid_domain(normalized_domain):
        local_analysis = investigate_domain(normalized_domain)
        threat_intelligence = _enrich_indicator(
            normalized_domain,
            external_lookup,
            get_domain_report,
            extract_domain_intelligence,
        )

        logger.info("Indicator classified as domain")

        return {
            "valid": True,
            "type": "domain",
            "indicator": normalized_domain,
            "analysis": local_analysis,
            "threat_intelligence": threat_intelligence,
        }

    logger.warning("Unknown indicator type received")

    return {
        "valid": False,
        "type": "unknown",
        "indicator": value,
        "error": "Unsupported or invalid indicator format",
    }
