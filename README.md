# Security MCP Server

[![CI](https://github.com/patadv24/MCP-Security-Server/actions/workflows/ci.yml/badge.svg)](https://github.com/patadv24/MCP-Security-Server/actions/workflows/ci.yml)
[![Agensi Skill](https://img.shields.io/badge/Agensi-Live%20Skill-0EA5E9.svg)](https://www.agensi.io/skills/security-ioc-triage-ip-domain-hash)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A Python **Model Context Protocol (MCP)** server that exposes standardized local Indicator of Compromise (IOC) analysis tools to AI clients, with optional, privacy-aware **VirusTotal v3** enrichment.

Built for authorized security triage, investigation workflows, and AI-assisted defensive automation.

---

## Architecture

```mermaid
flowchart TD
    A["AI / MCP Client (STDIO)"] --> B["server.py (MCPServer)"]
    B --> C["analyze_indicator(indicator, external_lookup)"]
    C --> D["IP Analysis (ipaddress)"]
    C --> E["Hash Analysis (MD5/SHA-1/256/384/512)"]
    C --> F["Domain Investigation (DNS + IP)"]
    D --> G{"external_lookup=True\nand routable?"}
    E --> H{"external_lookup=True?"}
    F --> H
    G -- Yes --> I["VirusTotal v3 Client\n(URL-encoded, TTL cache, rate limit)"]
    H -- Yes --> I
    G -- No --> J["Local-only result"]
    H -- No --> J
    I --> K["Normalized Assessment + Structured Result"]
    J --> K
```

---

## MCP Tools

| Tool | Purpose |
|---|---|
| `analyze_indicator(indicator, external_lookup=True)` | Auto-classifies IPv4/IPv6, hex hash, or domain, runs local analysis, and optionally enriches via VirusTotal |
| `analyze_ip(ip)` | Classifies IP version, private, loopback, multicast, reserved, and link-local properties |
| `analyze_hash(hash_value)` | Validates hex structure and reports length + possible algorithm (`MD5`, `SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`) |
| `resolve_dns(domain)` | Resolves a domain to sorted IPv4 and IPv6 addresses |
| `investigate_domain(domain)` | Combines DNS resolution with per-IP local analysis |
| `hello_security(name)` | Connectivity check |

---

## Security & Privacy Design

- **Never leaks IOCs or URLs in logs:** HTTP/network errors log only the exception class and HTTP status code — never the full request URL or indicator string.
- **No accidental internal-IP submission:** Non-routable IPs (private RFC1918, loopback, link-local, multicast, reserved, unspecified) are **never** sent to VirusTotal even when `external_lookup=True`.
- **Explicit local-only mode:** Pass `external_lookup=False` to analyze sensitive domains or hashes without contacting any external API.
- **Graceful degradation:** Missing `VT_API_KEY`, timeouts, HTTP errors, invalid JSON, or malformed payloads never crash local analysis.
- **URL encoding & input limits:** Direct VirusTotal lookups URL-encode indicators with `quote(..., safe="")`, and `analyze_indicator` rejects non-string or oversized inputs (>512 chars).
- **MCP STDIO safety:** Logs write to a file resolved from the repo root (or `SECURITY_MCP_LOG_DIR`) and never touch `stdout`.
- **Evidence over verdicts:** Reports engine counts and `detection_ratio` rather than declaring an indicator definitively "safe" or "malicious".

---

## Sample Normalized Assessment

```json
{
  "malicious_detections": 2,
  "suspicious_detections": 1,
  "harmless_detections": 50,
  "undetected_detections": 10,
  "timeout_detections": 0,
  "total_engines": 63,
  "detection_ratio": 0.0476
}
```

---

## Project Layout

```text
MCP-Security-Server/
├── .github/workflows/ci.yml        # ruff, pytest, pip-audit
├── skills/mcp-security-server/     # SKILL.md bundle for AI coding agents
├── src/security_mcp/
│   ├── intelligence/virustotal.py  # VT client, TTL cache, rate limiter, extractors
│   ├── tools/                      # dns, hash, ip, investigation, indicator
│   └── logging_config.py           # safe file logger (STDIO-friendly)
├── tests/                          # offline, deterministic pytest suite
├── Dockerfile                      # non-root Python 3.12-slim runtime
├── .env.example
├── pyproject.toml
├── requirements.txt
└── server.py
```

---

## Quick Start

```bash
git clone https://github.com/patadv24/MCP-Security-Server.git
cd MCP-Security-Server
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # add VT_API_KEY if using external enrichment
python server.py
```

### Configuration (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `VT_API_KEY` | *(required for external lookups)* | VirusTotal v3 API key (never commit `.env`) |
| `VT_CACHE_TTL_SECONDS` | `300` | In-memory cache TTL (`0` disables caching) |
| `VT_MIN_INTERVAL_SECONDS` | `0` | Minimum spacing between VT HTTP calls (set `15` for free tier 4 req/min) |
| `SECURITY_MCP_LOG_DIR` | `<repo>/logs` | Override log file directory |

### Docker (non-root)

```bash
docker build -t mcp-security-server:1.0.0 .
docker run --rm -i --env-file .env mcp-security-server:1.0.0
```

### MCP Inspector Validation

```bash
npx @modelcontextprotocol/inspector
```

Configure transport **`stdio`**, command pointing to your `.venv` Python binary, and argument `server.py`.

| Connection | IP (`8.8.8.8`) | Domain (`example.com`) | Hash (MD5) |
|---|---|---|---|
| ![Connected](screenshots/01-inspector-connected.png) | ![IP](screenshots/02-ip-analysis.png) | ![Domain](screenshots/03-domain-analysis.png) | ![Hash](screenshots/04-hash-analysis.png) |

---

## Agent Skill (`SKILL.md`)

A ready-to-use agent skill lives at [`skills/mcp-security-server/SKILL.md`](skills/mcp-security-server/SKILL.md). It instructs AI agents (Claude Code, Cursor, Codex, etc.) when to call each tool, how to respect `external_lookup=False` for sensitive indicators, and how to summarize VirusTotal evidence accurately without overstating certainty.

---

## Testing & Linting

All unit tests mock DNS and HTTP calls — zero internet access or API keys required.

```bash
python -m pytest -q
ruff check src tests server.py
```

Current suite: **52 passed**.

---

## Authorized Use Disclaimer

Intended strictly for defensive analysis, research, and authorized investigations. External threat-intelligence lookups send queried public indicators to VirusTotal; always disable external enrichment (`external_lookup=False`) for confidential, regulated, or internal indicators.

## License

MIT — see [LICENSE](LICENSE).
