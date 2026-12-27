#!/usr/bin/env python3
"""
agent_gate_mcp_server.py — Zero-Dependency Stdio MCP Server (JSON-RPC 2.0) for agent-gate v2.5.0.
Pure Python 3.10+ stdlib only. Works out-of-the-box in Claude Desktop, Claude Code, Cursor,
Gemini CLI, Codex, and Google Antigravity without installing third-party packages.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import agent_gate  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_directory",
        "description": (
            "Run deterministic zero-cloud static security & telemetry gates across a local repository directory "
            "(Supabase RLS CVE-2025-48757 with cross-migration folding, MCP tool-poisoning, Stripe/Paddle webhook "
            "HMAC & idempotency, exposed service_role keys, and Meta Pixel/CAPI pre-consent leaks)."
        ),
        "annotations": {
            "title": "Audit Local Codebase Directory",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to repository or directory to scan."},
                "target_name": {"type": "string", "description": "Optional human-readable project label."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_code_snippet",
        "description": (
            "Audit a raw SQL, TypeScript, JavaScript, Python, or HTML snippet for Supabase RLS gaps, "
            "missing SECURITY DEFINER search_path, unverified payment webhooks, and Meta CAPI deduplication issues."
        ),
        "annotations": {
            "title": "Audit Raw Code or SQL Snippet",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Raw SQL/TS/JS/Py/HTML source text."},
                "filename": {"type": "string", "description": "Logical filename (e.g. 'schema.sql' or 'webhook.ts')."},
            },
            "required": ["code"],
        },
    },
    {
        "name": "audit_mcp_manifest",
        "description": (
            "Audit an MCP tools/list JSON manifest for split prompt-injection payloads, deceptive readOnlyHint "
            "on mutating verbs, ANSI/Bidi terminal spoofing, and verify or compute a canonical TOFU SHA-256 pin."
        ),
        "annotations": {
            "title": "Audit MCP Tools Manifest & Compute TOFU SHA-256 Pin",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest_json": {"type": "string", "description": "Raw JSON string containing `{\"tools\": [...]}`."},
                "expected_sha256": {"type": "string", "description": "Optional expected TOFU SHA-256 hash."},
            },
            "required": ["manifest_json"],
        },
    },
]


def handle_jsonrpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = str(req.get("method") or "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agent-gate", "version": agent_gate.VERSION},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tname = str(params.get("name") or "")
        args = params.get("arguments") or {}
        try:
            if tname == "audit_directory":
                target_p = Path(str(args.get("path") or ".")).expanduser().resolve()
                if not target_p.is_dir():
                    raise ValueError(f"Directory not found: {target_p}")
                scan = agent_gate.scan_directory(target_p)
                bundle = agent_gate.build_report_bundle(
                    str(args.get("target_name") or target_p.name),
                    scan["findings"],
                    scanned_files=scan["scanned_files"],
                )
            elif tname == "audit_code_snippet":
                fname = str(args.get("filename") or "snippet.sql")
                res = agent_gate.audit_code_and_telemetry(str(args.get("code") or ""), source_label=fname)
                bundle = agent_gate.build_report_bundle(fname, res["findings"], scanned_files=1)
            elif tname == "audit_mcp_manifest":
                parsed = json.loads(str(args.get("manifest_json") or "{}"))
                if isinstance(parsed, list):
                    parsed = {"tools": parsed}
                res = agent_gate.audit_mcp_manifest(
                    parsed,
                    expected_sha256=str(args.get("expected_sha256") or ""),
                    source_label="mcp_manifest",
                )
                bundle = agent_gate.build_report_bundle("MCP Manifest", res["findings"], scanned_files=1)
                bundle["tofu_sha256"] = res.get("sha256", "")
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tname}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(bundle, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def selftest() -> int:
    init_r = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_r and init_r["result"]["serverInfo"]["name"] == "agent-gate"
    tools_r = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert tools_r and len(tools_r["result"]["tools"]) == 3
    call_r = handle_jsonrpc_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "audit_code_snippet",
            "arguments": {"code": "CREATE TABLE public.secrets (id uuid);", "filename": "01.sql"},
        },
    })
    assert call_r and call_r["result"]["isError"] is False
    payload = json.loads(call_r["result"]["content"][0]["text"])
    assert payload["ok"] is False and payload["critical_count"] >= 1
    print(f"SELFTEST PASS agent_gate_mcp_server v{agent_gate.VERSION}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="agent-gate Zero-Dependency Stdio MCP Server")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_jsonrpc_request(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
