import ipaddress
import logging

logger = logging.getLogger(__name__)


def analyze_ip(ip: str) -> dict:
    """Analyze an IP address and return basic security-relevant properties."""
    cleaned = ip.strip() if isinstance(ip, str) else ""

    try:
        address = ipaddress.ip_address(cleaned)

        result = {
            "ip": str(address),
            "valid": True,
            "version": f"IPv{address.version}",
            "private": address.is_private,
            "loopback": address.is_loopback,
            "multicast": address.is_multicast,
            "reserved": address.is_reserved,
            "link_local": address.is_link_local,
        }

        logger.info("IP analysis completed")
        return result

    except ValueError:
        logger.warning("Invalid IP address received")

        return {
            "ip": cleaned,
            "valid": False,
            "error": "Invalid IP address",
        }
