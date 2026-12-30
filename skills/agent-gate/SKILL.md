---
name: agent-gate
description: >-
  Run deterministic zero-dependency security and telemetry checks on Supabase SQL migrations
  (missing RLS, CVE-2025-48757 permissive USING(true) policies without TO service_role),
  MCP tool schemas (prompt injection, deceptive readOnlyHint, TOFU SHA-256 pins),
  Stripe/Paddle webhooks (HMAC signature & event_id idempotency), and Meta Pixel/CAPI
  pre-consent leaks. Use before deploying Supabase migrations, MCP servers, payment webhooks,
  or ad-tracking tags.
---

# Agent-Gate Deterministic Security & Telemetry Skill

Run `agent_gate.py` (pure Python 3.10+ stdlib, zero external packages) before shipping migrations, webhooks, MCP servers, or tracking pixels:

## Quick Audit Commands

```bash
# 1. Scan an entire project directory (with cross-migration Supabase RLS folding)
python3 agent_gate.py --scan-dir . --target-name "Pre-Deploy Security Gate" --markdown teardown.md

# 2. Audit an MCP tools/list manifest and verify/pin its canonical TOFU SHA-256
python3 agent_gate.py --mcp tools.json

# 3. Diff two Playwright trace.zip files in streaming memory (CI flake root-cause)
python3 agent_gate.py --trace-diff baseline-trace.zip failing-trace.zip

# 4. Run as a zero-dependency Stdio MCP Server
python3 agent_gate_mcp_server.py
```

## Critical Rules Checked
1. **Supabase RLS (`CVE-2025-48757`):** Every `public.*` table must `ENABLE ROW LEVEL SECURITY`. Never write `CREATE POLICY "..." ON tbl FOR ALL USING (true);` without `TO service_role` — PostgreSQL defaults omitted `TO` clauses to `PUBLIC` (`anon` + `authenticated`).
2. **Payment Webhooks:** Inbound Stripe/Paddle/LemonSqueezy/Omise webhook handlers must verify raw-body cryptographic signatures (`constructEvent` / `hmac.compare_digest` / `timingSafeEqual`) AND persist `event.id` idempotently.
3. **Meta Pixel & CAPI:** Never fire unconsented `fbq` tags on healthcare/clinical URLs, and always share a deterministic `eventID` / `event_id` between browser Pixel and Server-Side CAPI.
4. **MCP Tool Schemas:** Strip embedded prompt-injection instructions, never set `readOnlyHint: true` on mutating verbs, and pin canonical `SHA-256` manifest hashes.
