# `agent-gate` v2.8.0 — CLI, Stdio + Streamable HTTP MCP Server & Agent Skill

[![Tests](https://img.shields.io/badge/tests-15%2F15%20passing-brightgreen.svg)](tests/)
[![MCP Server](https://img.shields.io/badge/MCP-Stdio%20%2B%20Streamable%20HTTP-purple.svg)](agent_gate_mcp_server.py)
[![Agent Skill](https://img.shields.io/badge/skills.sh-hazephoenix%2Fagent--gate-orange.svg)](skills/agent-gate/SKILL.md)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib)-brightgreen.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/hazephoenix-agent-gate-wuhw97?v=6e92c6270dc0426fa3d2e1489d185492)](https://m8ven.ai/mcp/hazephoenix-agent-gate-wuhw97?s=readme)

**Zero-dependency deterministic security & telemetry CI gate** for MCP servers, vibe-coded SaaS (Supabase / Stripe / Paddle), and ad-tracking funnels (Meta CAPI / Pre-Consent).

- **100% local & deterministic** — Python 3.10+ stdlib only, zero third-party packages, zero cloud telemetry.
- **Instant executive deliverables** — outputs machine JSON, a branded **HTML Audit Scorecard**, a **1-page Markdown Teardown**, and a **SHA-256 verification receipt**.

## What It Catches

| Gate | Threats Detected |
|---|---|
| `mcp_2026_contract` | MCP `resultContract` (`resultType="complete"`) missing `ttlMs >= 0` or `cacheScope` |
| `tofu_sha256_lock` | Silent upstream MCP tool rug-pulls via canonical `tools/list` SHA-256 pin mismatch |
| `sharelock_split` | Split & nested `inputSchema` prompt-injection payloads across multiple tools |
| `ansi_terminal_spoof` | Hidden ANSI escape codes (`\x1b[`) and Unicode bidi override spoofing (`\u202e`) |
| `shadow_and_hints` | Cross-server tool shadowing and mutating tools falsely tagged `readOnlyHint: true` |
| `supabase_rls` | Tables missing `ENABLE ROW LEVEL SECURITY` and permissive `CVE-2025-48757` (`USING (true)` / `1=1`) |
| `secret_exposure` | `VITE_` / `NEXT_PUBLIC_` client leaks of `service_role` or `sb_secret_` keys |
| `payment_webhook` | Stripe / Paddle / Omise webhooks missing signature verification or `event_id` deduplication |
| `postgres_hardening` | `SECURITY DEFINER` functions missing `SET search_path` or executing dynamic SQL (`EXECUTE`) without `REVOKE EXECUTE FROM PUBLIC/anon` |
| `storage_exposure` | Public Supabase Storage buckets holding KYC / invoice / medical / private documents |
| `billing_toctou` | Balance/refund read-modify-write race conditions missing `SELECT ... FOR UPDATE` |
| `meta_capi_dedup` | Meta Pixel conversion events missing `eventID` deduplication |
| `preconsent_telemetry` | Health/sensitive quizzes firing Meta Pixel / GTM prior to explicit consent |
| `playwright_trace_diff` | Zero-unpack streaming Playwright `trace.zip` diffing (`--trace-diff` CLI & `diff_playwright_traces` MCP tool) for CI flake/timing/request triage |

## Quickstart (30 Seconds)

```bash
# Scan an entire repository and generate an executive HTML scorecard + receipt
python3 agent_gate.py \
  --scan-dir ./examples \
  --target-name "Demo SaaS & MCP Audit" \
  --html scorecard.html \
  --markdown teardown.md \
  --receipt receipt.json

# Scan a single MCP tools manifest against a pinned SHA-256
python3 agent_gate.py --mcp tools.json --expected-sha256 <pinned_sha256>

# Diff two Playwright trace.zip files without unpacking to disk
python3 agent_gate.py --trace-diff baseline-trace.zip failing-trace.zip

# Run unit tests
python3 -m unittest discover -s tests -v
```

## Use via `uvx` / `pip`, `skills.sh`, Stdio MCP, or Streamable HTTP MCP

```bash
# Run directly from GitHub with zero cloning via uvx
uvx --from git+https://github.com/hazephoenix/agent-gate agent-gate --scan-dir .

# Install Agent Skill into Claude Code / Cursor / Gemini CLI / Codex / Antigravity
npx skills add hazephoenix/agent-gate

# Launch Streamable HTTP MCP Server (/mcp, /health, /.well-known/mcp.json)
python3 agent_gate_mcp_server.py --http --port 8080
```

Or add the zero-dependency **Stdio MCP Server** (`agent_gate_mcp_server.py`) to `claude_desktop_config.json` / `mcp_config.json`:

```json
{
  "mcpServers": {
    "agent-gate": {
      "command": "python3",
      "args": ["/path/to/agent-gate/agent_gate_mcp_server.py"]
    }
  }
}
```


## Live Cloud Actors in Official Apify Store (`agent-gate`)

- **[`agent-gate/agent-gate-mcp-server`](https://apify.com/agent-gate/agent-gate-mcp-server)** — Standby Streamable-HTTP MCP Server (`POST /mcp`, OpenAPI v3)
- **[`agent-gate/agent-gate-mcp-capi-rls-auditor`](https://apify.com/agent-gate/agent-gate-mcp-capi-rls-auditor)** — 4-in-1 AI Search (`GEO`), Meta CAPI, MCP & Supabase RLS Auditor
- **[`agent-gate/llms-txt-and-geo-schema-generator`](https://apify.com/agent-gate/llms-txt-and-geo-schema-generator)** — Automated `/llms.txt` & `Schema.org JSON-LD` Builder
- **[`agent-gate/ecom-capi-and-geo-lead-auditor`](https://apify.com/agent-gate/ecom-capi-and-geo-lead-auditor)** — Shopify & WooCommerce Meta CAPI & AI-Shopping Lead Qualifier

## Need a 48-Hour Production Fix?
If `agent-gate` flags critical RLS, webhook, MCP, or Meta CAPI gaps in your stack and you want them patched, verified with regression tests, and shipped cleanly in 48 hours, reach out for a fixed-scope **48h Security & Telemetry Rescue Sprint** (`brutskiidenis@gmail.com`).

> *Engineering QA & static/telemetry security diagnostic only (not legal advice).*
