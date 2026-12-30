from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

OSS_DIR = Path(__file__).resolve().parents[1]
if str(OSS_DIR) not in sys.path:
    sys.path.insert(0, str(OSS_DIR))

import agent_gate  # noqa: E402
import agent_gate_mcp_server  # noqa: E402
import trace_diff  # noqa: E402


def _make_trace_zip(
    path: Path,
    *,
    actions: list[dict],
    network: list[dict] | None = None,
    errors: list[dict] | None = None,
    include_dummy_png: bool = True,
) -> None:
    trace_lines = [json.dumps({"type": "context-options", "version": 8, "browserName": "chromium"})]
    for a in actions:
        cid = a["callId"]
        trace_lines.append(
            json.dumps(
                {
                    "type": "before",
                    "callId": cid,
                    "apiName": a["apiName"],
                    "params": {"selector": a.get("selector", ""), "strict": True},
                    "startTime": a["time"],
                    "stack": [{"file": "checkout.spec.ts", "line": 42}],
                }
            )
        )
        for msg in a.get("logs", []):
            trace_lines.append(json.dumps({"type": "log", "callId": cid, "time": a["time"] + 1, "message": msg}))
        after_ev: dict = {"type": "after", "callId": cid, "endTime": a["time"] + 10}
        if a.get("error"):
            after_ev["error"] = {"message": a["error"]}
        trace_lines.append(json.dumps(after_ev))

    for err in errors or []:
        trace_lines.append(json.dumps({"type": "error", **err}))

    net_lines = [json.dumps({"type": "resource-snapshot", "snapshot": n}) for n in (network or [])]

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("0-trace.trace", "\n".join(trace_lines) + "\n")
        if net_lines:
            zf.writestr("0-trace.network", "\n".join(net_lines) + "\n")
        if include_dummy_png:
            zf.writestr("resources/screenshot_1.png", b"\x89PNG\r\n\x1a\n" + (b"A" * 65536))


class TestPlaywrightTraceDiff(unittest.TestCase):
    def test_streaming_diff_scrubs_secrets_and_detects_precursor_net_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            pass_zip = tmp / "pass.zip"
            fail_zip = tmp / "fail.zip"

            _make_trace_zip(
                pass_zip,
                actions=[
                    {"callId": "c1", "apiName": "page.goto", "selector": "", "time": 100},
                    {"callId": "c2", "apiName": "locator.click", "selector": "button#pay", "time": 200},
                ],
                network=[
                    {
                        "monotonicTime": 150,
                        "request": {
                            "method": "POST",
                            "url": "http://localhost:43123/api/checkout?token=secret_nonce_999",
                            "headers": [{"name": "Authorization", "value": "Bearer super_secret_token_abc12345"}],
                        },
                        "response": {"status": 200, "headers": []},
                    }
                ],
            )
            _make_trace_zip(
                fail_zip,
                actions=[
                    {"callId": "c1", "apiName": "page.goto", "selector": "", "time": 100},
                    {
                        "callId": "c2",
                        "apiName": "locator.click",
                        "selector": "button#pay\u200b",
                        "time": 200,
                        "error": "Timeout waiting for button#pay; Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig12345678",
                    },
                ],
                network=[
                    {
                        "monotonicTime": 150,
                        "request": {
                            "method": "POST",
                            "url": "http://localhost:59991/api/checkout?token=another_secret_111",
                            "headers": [{"name": "Authorization", "value": "Bearer fail_secret_xyz98765"}],
                        },
                        "response": {"status": 503, "headers": []},
                    }
                ],
            )

            res = trace_diff.diff_playwright_traces(pass_zip, fail_zip)
            self.assertTrue(res["ok"])
            self.assertEqual(res["root_cause"]["rule"], "PRECURSOR_NET_DIFF")
            self.assertFalse(res["security_hygiene"]["resources_binary_unpacked"])
            self.assertGreaterEqual(res["security_hygiene"]["hidden_bidi_zw_stripped"], 1)

            raw_json = json.dumps(res)
            self.assertNotIn("super_secret_token_abc12345", raw_json)
            self.assertNotIn("fail_secret_xyz98765", raw_json)
            self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", raw_json)
            self.assertNotIn("secret_nonce_999", raw_json)

            md = trace_diff.render_trace_diff_markdown(res)
            self.assertIn("PRECURSOR_NET_DIFF", md)
            self.assertLess(len(md), 3000)

            # CLI --trace-diff smoke test
            md_out = tmp / "diff.md"
            rcpt_out = tmp / "diff.json"
            rc = agent_gate.main(["--trace-diff", str(pass_zip), str(fail_zip), "--markdown", str(md_out), "--receipt", str(rcpt_out)])
            self.assertEqual(rc, 0)
            self.assertTrue(md_out.is_file() and rcpt_out.is_file())

    def test_pw166_inert_rfc6265_and_retry_state_leak_classifiers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            pass_zip = tmp / "pass.zip"
            _make_trace_zip(
                pass_zip,
                actions=[{"callId": "c1", "apiName": "locator.click", "selector": "#submit", "time": 100}],
                network=[
                    {
                        "monotonicTime": 50,
                        "request": {"method": "POST", "url": "https://app.example/api/login", "headers": []},
                        "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "sid=abc"}]},
                    },
                    {
                        "monotonicTime": 80,
                        "request": {"method": "GET", "url": "https://app.example/apiv2/me", "headers": [{"name": "Cookie", "value": "sid=abc"}]},
                        "response": {"status": 200, "headers": []},
                    },
                ],
            )

            # 1. PW_166_INERT_LOCK
            inert_zip = tmp / "inert.zip"
            _make_trace_zip(
                inert_zip,
                actions=[
                    {
                        "callId": "c1",
                        "apiName": "locator.click",
                        "selector": "#submit",
                        "time": 100,
                        "logs": ["waiting for element to be enabled", "element is inert"],
                        "error": "Timeout 30000ms exceeded",
                    }
                ],
            )
            r_inert = trace_diff.diff_playwright_traces(pass_zip, inert_zip)
            self.assertEqual(r_inert["root_cause"]["rule"], "PW_166_INERT_LOCK")

            # 2. PW_166_RFC6265_COOKIE
            cookie_zip = tmp / "cookie.zip"
            _make_trace_zip(
                cookie_zip,
                actions=[{"callId": "c1", "apiName": "locator.click", "selector": "#submit", "time": 100}],
                network=[
                    {
                        "monotonicTime": 50,
                        "request": {"method": "POST", "url": "https://app.example/api/login", "headers": []},
                        "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "sid=abc"}]},
                    },
                    {
                        "monotonicTime": 80,
                        "request": {"method": "GET", "url": "https://app.example/apiv2/me", "headers": []},
                        "response": {"status": 401, "headers": []},
                    },
                ],
            )
            r_cookie = trace_diff.diff_playwright_traces(pass_zip, cookie_zip)
            self.assertEqual(r_cookie["root_cause"]["rule"], "PW_166_RFC6265_COOKIE")

            # 3. RETRY_STATE_LEAK + MCP JSON-RPC invocation
            retry_zip = tmp / "retry.zip"
            _make_trace_zip(
                retry_zip,
                actions=[
                    {
                        "callId": "c1",
                        "apiName": "page.route",
                        "selector": "**/api/*",
                        "time": 100,
                        "error": "Route is already handled!",
                    }
                ],
            )
            rpc_resp = agent_gate_mcp_server.handle_jsonrpc_request(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "diff_playwright_traces",
                        "arguments": {"pass_zip": str(pass_zip), "fail_zip": str(retry_zip)},
                    },
                },
                allow_local_fs=True,
            )
            self.assertIsNotNone(rpc_resp)
            payload = json.loads(rpc_resp["result"]["content"][0]["text"])
            self.assertEqual(payload["root_cause"]["rule"], "RETRY_STATE_LEAK")

            # Remote HTTP endpoint must reject diff_playwright_traces
            remote_resp = agent_gate_mcp_server.handle_jsonrpc_request(
                {
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "tools/call",
                    "params": {
                        "name": "diff_playwright_traces",
                        "arguments": {"pass_zip": str(pass_zip), "fail_zip": str(retry_zip)},
                    },
                },
                allow_local_fs=False,
            )
            self.assertTrue(remote_resp["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
