# Security MCP Server — Tool Reference

All tools are exposed over MCP `stdio` transport by `server.py`.

## `analyze_indicator`
- **Parameters:**
  - `indicator` (`string`, required, max 512 chars): IPv4/IPv6 address, hex file hash, or domain name.
  - `external_lookup` (`boolean`, default `true`): Set `false` to prevent sending the indicator to VirusTotal.
- **Behavior:**
  - Classifies as `ip`, `hash`, `domain`, or `unknown`.
  - Non-routable IPs (`private`, `loopback`, `multicast`, `link_local`, `reserved`, `unspecified`) automatically skip VirusTotal.
- **Output keys:** `valid`, `type`, `indicator`, `analysis`, `threat_intelligence` (`source`, `available`, `data`).

## `analyze_ip`
- **Parameters:** `ip` (`string`, required)
- **Output keys:** `ip`, `valid`, `version`, `private`, `loopback`, `multicast`, `reserved`, `link_local` (or `error`).

## `analyze_hash`
- **Parameters:** `hash_value` (`string`, required)
- **Supported structural lengths:** 32 (`MD5`), 40 (`SHA-1`), 64 (`SHA-256`), 96 (`SHA-384`), 128 (`SHA-512`).
- **Output keys:** `hash`, `valid_hex`, `length`, `possible_algorithm` (or `valid=false`, `error`).

## `resolve_dns`
- **Parameters:** `domain` (`string`, required)
- **Output keys:** `domain`, `valid`, `ipv4` (sorted list), `ipv6` (sorted list) (or `error`).

## `investigate_domain`
- **Parameters:** `domain` (`string`, required)
- **Output keys:** `domain`, `valid`, `resolved_ipv4`, `resolved_ipv6`, `ip_analysis` (list of `analyze_ip` dicts) (or `error`).

## `hello_security`
- **Parameters:** `name` (`string`, required)
- **Output:** greeting string confirming server connectivity.
