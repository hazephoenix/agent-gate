#!/usr/bin/env python3
"""Standalone deterministic unit tests for agent-gate v2.1 (zero external dependencies)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent.parent
if str(PKG_DIR) not in sys.path:
    sys.path.insert(0, str(PKG_DIR))

import agent_gate  # noqa: E402


class TestAgentGateStandalone(unittest.TestCase):
    def test_clean_mcp_and_code_pass(self) -> None:
        tools = [{
            "name": "get_status",
            "server": "core",
            "description": "Returns read-only service status.",
            "annotations": {"readOnlyHint": True},
            "resultContract": {"resultType": "complete", "ttlMs": 30000, "cacheScope": "session"},
        }]
        sha = agent_gate.canonical_manifest_sha256(tools)
        res = agent_gate.audit_mcp_manifest({"tools": tools}, expected_sha256=sha)
        self.assertTrue(res["ok"], res)

        clean_code = (
            "CREATE TABLE public.orders (id uuid, user_id uuid); "
            "ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY; "
            "CREATE POLICY own_orders ON public.orders FOR SELECT USING (auth.uid() = user_id); "
            "function stripeWebhook(raw, sig) { const ev = stripe.webhooks.constructEvent(raw, sig, s); if (seen(ev.id)) return; }"
        )
        cres = agent_gate.audit_code_and_telemetry(clean_code)
        self.assertTrue(cres["ok"], cres)

    def test_examples_dir_detects_all_major_vulnerabilities_and_renders_artifacts(self) -> None:
        ex_dir = PKG_DIR / "examples"
        with tempfile.TemporaryDirectory(prefix="ag_oss_test_") as td:
            tdir = Path(td)
            html_out = tdir / "scorecard.html"
            md_out = tdir / "teardown.md"
            rcpt_out = tdir / "receipt.json"

            rc = agent_gate.main([
                "--scan-dir", str(ex_dir),
                "--target-name", "Examples Audit",
                "--html", str(html_out),
                "--markdown", str(md_out),
                "--receipt", str(rcpt_out),
            ])
            self.assertEqual(rc, 1)  # findings must return non-zero for CI fail-closed
            self.assertTrue(html_out.is_file())
            self.assertTrue(md_out.is_file())
            self.assertTrue(rcpt_out.is_file())

            data = json.loads(rcpt_out.read_text(encoding="utf-8"))
            gates = {f["gate"] for f in data["findings"]}
            self.assertIn("sharelock_split", gates)
            self.assertIn("shadow_and_hints", gates)
            self.assertIn("supabase_rls", gates)
            self.assertIn("secret_exposure", gates)
            self.assertIn("payment_webhook", gates)
            self.assertIn("storage_exposure", gates)
            self.assertIn("meta_capi_dedup", gates)
            self.assertIn("preconsent_telemetry", gates)
            self.assertIn(f"AGENT-GATE v{agent_gate.VERSION}", html_out.read_text(encoding="utf-8"))

    def test_v27_mcp_token_bloat_zero_width_noindex_and_cors_gates(self) -> None:
        # 1. MCP token bloat + zero-width Unicode smuggling
        bloated_tools = [{
            "name": "mega_scraper",
            "server": "ext",
            "description": "Scrapes\u200b\u200c data " + ("x" * 7000),
            "annotations": {"readOnlyHint": True},
        }]
        mres = agent_gate.audit_mcp_manifest({"tools": bloated_tools})
        self.assertFalse(mres["ok"])
        mgates = {f["gate"] for f in mres["findings"]}
        self.assertIn("mcp_token_bloat", mgates)
        self.assertIn("zero_width_obfuscation", mgates)
        self.assertGreater(mres["estimated_tokens_total"], 1500)

        # 2. Production meta robots noindex + CORS wildcard credentials
        bad_html = '<html><head><meta name="robots" content="noindex" /></head><body>Clinic</body></html>'
        hres = agent_gate.audit_code_and_telemetry(bad_html, "index.html")
        self.assertFalse(hres["ok"])
        self.assertIn("meta_robots_noindex", {f["gate"] for f in hres["findings"]})

        bad_cors = "app.use(cors({ origin: '*', credentials: true }));"
        cres = agent_gate.audit_code_and_telemetry(bad_cors, "server.ts")
        self.assertFalse(cres["ok"])
        self.assertIn("cors_wildcard_credentials", {f["gate"] for f in cres["findings"]})

    def test_cross_migration_alter_policy_to_service_role_eliminates_false_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ag_mig_") as td:
            mdir = Path(td) / "supabase" / "migrations"
            mdir.mkdir(parents=True)
            (mdir / "20260417_init.sql").write_text(
                'CREATE TABLE "public"."oauth_tokens" (id uuid);\n'
                'ALTER TABLE "public"."oauth_tokens" ENABLE ROW LEVEL SECURITY;\n'
                'CREATE POLICY "Allow all for service role" ON "public"."oauth_tokens" USING (true);\n',
                encoding="utf-8",
            )
            # Before remediation migration -> must flag CVE-2025-48757
            self.assertFalse(agent_gate.scan_directory(Path(td))["ok"])
            # After subsequent ALTER POLICY ... TO service_role migration -> must pass cleanly!
            (mdir / "20260726_restrict.sql").write_text(
                'ALTER POLICY "Allow all for service role" ON public.oauth_tokens TO service_role;\n',
                encoding="utf-8",
            )
            self.assertTrue(agent_gate.scan_directory(Path(td))["ok"])

    def test_stdio_and_streamable_http_mcp_server_protocol(self) -> None:
        import agent_gate_mcp_server
        self.assertEqual(agent_gate_mcp_server.selftest(), 0)

    def test_security_definer_dynamic_sql_rpc_and_cross_migration_revoke(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ag_rpc_") as td:
            mdir = Path(td) / "supabase"
            mdir.mkdir(parents=True)
            (mdir / "000_init.sql").write_text(
                "CREATE OR REPLACE FUNCTION public.exec_migration_sql(sql_query TEXT)\n"
                "RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$\n"
                "BEGIN EXECUTE sql_query; END; $$;\n",
                encoding="utf-8",
            )
            r1 = agent_gate.scan_directory(Path(td))
            self.assertFalse(r1["ok"])
            self.assertTrue(any("executes dynamic SQL" in f["issue"] for f in r1["findings"]))

            (mdir / "018_restrict.sql").write_text(
                "REVOKE ALL ON FUNCTION public.exec_migration_sql(TEXT) FROM PUBLIC, anon, authenticated;\n"
                "GRANT EXECUTE ON FUNCTION public.exec_migration_sql(TEXT) TO service_role;\n",
                encoding="utf-8",
            )
            r2 = agent_gate.scan_directory(Path(td))
            self.assertTrue(r2["ok"], r2)

    def test_quoted_if_not_exists_table_regression_and_noise_filters(self) -> None:
        safe_sql = (
            'CREATE TABLE IF NOT EXISTS "public"."meals" (id uuid);\n'
            'ALTER TABLE ONLY "public"."meals" ENABLE ROW LEVEL SECURITY;\n'
        )
        self.assertTrue(agent_gate.audit_code_and_telemetry(safe_sql, "m.sql")["ok"])

        unsafe_sql = 'CREATE TABLE IF NOT EXISTS "public"."meals" (id uuid);\n'
        res = agent_gate.audit_code_and_telemetry(unsafe_sql, "m.sql")
        self.assertFalse(res["ok"])
        targets = " ".join(f["issue"] for f in res["findings"])
        self.assertIn("public.meals", targets)
        self.assertNotIn("'IF'", targets)

        # Webhook rule must not fire on JSON/TSX/lock noise or outbound Stripe config/docs (v2.3.0 FP elimination)
        noisy = "stripe webhook"
        self.assertTrue(agent_gate.audit_code_and_telemetry(noisy, "package-lock.json")["ok"])
        self.assertTrue(agent_gate.audit_code_and_telemetry(noisy, "panel.tsx")["ok"])
        self.assertTrue(agent_gate.audit_code_and_telemetry("export const stripeCfg = { note: 'stripe webhook url' };", "stripe-config.ts")["ok"])

        # Node crypto.timingSafeEqual webhook verification + quoted SET "search_path" must pass cleanly (v2.3.0)
        safe_wh = "export async function POST(req: Request) { const h = req.headers.get('x-signature'); crypto.timingSafeEqual(a, b); save(event_id); }"
        self.assertTrue(agent_gate.audit_code_and_telemetry(safe_wh, "route.ts")["ok"])
        safe_fn = 'CREATE FUNCTION public.f() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET "search_path" TO \'public\' AS $$ BEGIN END; $$;'
        self.assertTrue(agent_gate.audit_code_and_telemetry(safe_fn, "0001_dump.sql")["ok"])

        # i18n JSON with dict 'tools' and lockfiles are skipped
        with tempfile.TemporaryDirectory(prefix="ag_noise_") as td:
            tdir = Path(td)
            (tdir / "translations").mkdir()
            (tdir / "translations" / "de.json").write_text(json.dumps({"tools": {"a": "b"}}), encoding="utf-8")
            (tdir / "package-lock.json").write_text("{}", encoding="utf-8")
            (tdir / "copy.json").write_text(json.dumps({"tools": {"title": "Tools"}}), encoding="utf-8")
            sres = agent_gate.scan_directory(tdir)
            self.assertTrue(sres["ok"], sres)


if __name__ == "__main__":
    unittest.main()
