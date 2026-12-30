---
name: mcp-security-server-ioc-triage
description: Safely triage IP addresses, domains, DNS records, and file hashes using the Security MCP Server tools. Enforces privacy-first local analysis, skips external VirusTotal submission for internal or sensitive indicators, and reports evidence ratios without claiming definitive verdicts.
---

# Security MCP Server — IOC Triage Skill

Use this skill whenever the user asks to inspect, classify, resolve, enrich, or triage an Indicator of Compromise (IOC) — including IPv4/IPv6 addresses, domains/subdomains, or cryptographic file hashes (`MD5`, `SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`) — through a connected **Security MCP Server**.

## When to Use

- Investigating suspicious IPs, domains, or file hashes during incident triage or alert review.
- Checking whether an IP is private, loopback, multicast, link-local, or reserved before taking action.
- Resolving a domain to IPv4/IPv6 addresses and inspecting each resolved address.
- Enriching public indicators with VirusTotal v3 detection statistics when configured.

## Privacy & Safety Rules (Always Follow)

1. **Default to local-only for sensitive or internal data.** Set `external_lookup=false` on `analyze_indicator` whenever the indicator comes from:
   - Private/internal corporate networks (RFC 1918, `.local`, `.internal`, split-horizon DNS).
   - Unreleased binaries, proprietary files, or confidential customer logs.
   - Any investigation where the user says "offline", "local only", "do not upload", or "confidential".
2. **Never ask the user to paste API keys into chat.** The server reads `VT_API_KEY` from its local environment or `.env` file.
3. **Never claim an indicator is definitively "safe" or "clean".** Zero detections only means no engine flagged it at lookup time. Always quote exact counts (`malicious`, `suspicious`, `harmless`, `undetected`, `total_engines`, and `detection_ratio`).
4. **Treat hash algorithm labels as structural hints.** Length-based matching reports a *possible* algorithm (e.g., 32 hex chars → possible `MD5`), not cryptographic proof.
5. **Confirm authorization.** Only analyze indicators the user is authorized to investigate.

## Tool Selection Workflow

See `references/tool-schemas.md` for full parameter and output details.

1. **Start with `analyze_indicator(indicator, external_lookup)`** for general triage:
   - Automatically normalizes whitespace/casing/trailing dots.
   - Routes to IP analysis, hash analysis, or domain investigation.
   - Non-routable IPs automatically skip VirusTotal even if `external_lookup=true`.
2. **Use targeted local-only tools** when you need one specific step without enrichment:
   - `analyze_ip(ip)` — address classification flags only.
   - `analyze_hash(hash_value)` — hex validation, length, and possible algorithm only.
   - `resolve_dns(domain)` — sorted IPv4 and IPv6 resolution only.
   - `investigate_domain(domain)` — DNS resolution plus per-IP local classification.
3. **Use `hello_security(name)`** only to verify MCP connectivity.

## Reporting Format

Return a concise, structured triage summary:

- **Indicator & Type:** normalized value + detected type (`ip`, `domain`, or `hash`).
- **Local Findings:** key properties (e.g., IP version/scope, resolved IPs, hash length/possible algorithm).
- **Threat Intelligence:**
  - If available: `malicious / suspicious / total_engines` (`detection_ratio`), reputation, ASN/owner or registrar/file type, tags, and `last_analysis_date`.
  - If unavailable: clearly state the reason (disabled, non-routable IP, missing `VT_API_KEY`, timeout, or HTTP error) — local findings remain valid.
- **Assessment & Next Step:** cautious evidence-based note plus 1–2 practical defensive follow-ups (e.g., check proxy/DNS logs, correlate across endpoints, isolate host only if corroborated).

## Error Handling

- If `threat_intelligence.available` is `false`, do **not** retry endlessly or discard local results. Summarize local findings and note the exact limitation (for example, rate limit HTTP 429 or missing `VT_API_KEY`).
- If `valid` is `false`, tell the user the indicator format is unsupported or exceeds the 512-character limit and ask them to verify the value.
