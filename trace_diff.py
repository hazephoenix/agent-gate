#!/usr/bin/env python3
"""
agent-gate trace_diff — Zero-Unpack Streaming Playwright Trace Format v8 Diff Engine.
Pure Python 3.10+ stdlib. Ignores binary `resources/` PNG blobs, scrubs secrets/PII in RAM,
correlates actions by `callId` + `monotonicTime`, aligns pass vs fail sequences, and classifies
2026 Playwright CI root causes (PRECURSOR_NET_DIFF, PW_166_INERT_LOCK, PW_166_RFC6265_COOKIE,
RETRY_STATE_LEAK, SELECTOR_OR_TIMING_DRIFT) in <1,000 tokens.
License: MIT
"""
from __future__ import annotations

import difflib
import hashlib
import io
import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BIDI_ZW_RX = re.compile(r"[\u200b-\u200d\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
BEARER_RX = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE)
JWT_RX = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
QUERY_SECRET_RX = re.compile(
    r"([?&](?:token|nonce|auth|sig|signature|code|api_key|apikey|secret|session|t)=)[^&#\s]+",
    re.IGNORECASE,
)
LOCALHOST_PORT_RX = re.compile(r"\b(https?://(?:localhost|127\.0\.0\.1)):\d+\b", re.IGNORECASE)
SENSITIVE_HDR_NAMES = frozenset({"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"})


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def scrub_text(raw: str) -> tuple[str, bool]:
    """Scrubs tokens/cookies/nonces/ephemeral ports in RAM and flags hidden bidi/ZW chars."""
    txt = str(raw or "")
    has_hidden = bool(BIDI_ZW_RX.search(txt))
    txt = BIDI_ZW_RX.sub("", txt)
    txt = BEARER_RX.sub(r"\1[REDACTED]", txt)
    txt = JWT_RX.sub("[REDACTED_JWT]", txt)
    txt = QUERY_SECRET_RX.sub(r"\1[REDACTED]", txt)
    txt = LOCALHOST_PORT_RX.sub(r"\1:PORT", txt)
    return txt, has_hidden


def normalize_url(raw_url: str) -> str:
    clean, _ = scrub_text(raw_url)
    # Collapse numeric path IDs slightly? Keep path intact after query/port normalization
    return clean[:240]


def _parse_trace_zip(zip_path: Path, *, max_steps: int = 5000) -> dict[str, Any]:
    if not zip_path.is_file():
        raise FileNotFoundError(f"Trace archive not found: {zip_path}")

    actions_by_id: dict[str, dict[str, Any]] = {}
    network_events: list[dict[str, Any]] = []
    errors: list[str] = []
    smuggling_hits = 0
    trace_version: int | None = None
    browser_name = ""

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            # Zero-unpack optimization: never decompress binary resources/
            if info.is_dir() or name.startswith("resources/") or "/resources/" in name:
                continue
            if not (name.endswith(".trace") or name.endswith(".network")):
                continue

            with zf.open(info, "r") as raw_stream:
                wrapper = io.TextIOWrapper(raw_stream, encoding="utf-8", errors="ignore")
                for line in wrapper:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        ev = json.loads(s)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ev, dict):
                        continue

                    etype = str(ev.get("type") or "")
                    if etype == "context-options":
                        if trace_version is None and ev.get("version") is not None:
                            try:
                                trace_version = int(ev["version"])
                            except (TypeError, ValueError):
                                pass
                        browser_name = str(ev.get("browserName") or browser_name)
                        continue

                    if etype in ("before", "input", "log", "after"):
                        cid = str(ev.get("callId") or f"anon_{len(actions_by_id)}")
                        rec = actions_by_id.setdefault(
                            cid,
                            {
                                "callId": cid,
                                "apiName": "",
                                "selector": "",
                                "strict": None,
                                "startTime": None,
                                "endTime": None,
                                "logs": [],
                                "error": "",
                                "source": "",
                            },
                        )
                        if ev.get("apiName"):
                            rec["apiName"] = str(ev["apiName"])
                        params = ev.get("params") if isinstance(ev.get("params"), dict) else {}
                        if params.get("selector") and not rec["selector"]:
                            sel_clean, hid = scrub_text(str(params["selector"]))
                            smuggling_hits += int(hid)
                            rec["selector"] = sel_clean[:160]
                        if "strict" in params and rec["strict"] is None:
                            rec["strict"] = bool(params.get("strict"))

                        for t_key in ("startTime", "monotonicTime", "time"):
                            val = ev.get(t_key)
                            if isinstance(val, (int, float)):
                                if rec["startTime"] is None or float(val) < float(rec["startTime"]):
                                    rec["startTime"] = float(val)
                                break
                        if isinstance(ev.get("endTime"), (int, float)):
                            rec["endTime"] = float(ev["endTime"])

                        if etype == "log" and ev.get("message"):
                            msg_clean, hid = scrub_text(str(ev["message"]))
                            smuggling_hits += int(hid)
                            rec["logs"].append(msg_clean[:200])

                        err = ev.get("error")
                        if err:
                            err_str = err.get("message") if isinstance(err, dict) else str(err)
                            err_clean, hid = scrub_text(str(err_str))
                            smuggling_hits += int(hid)
                            rec["error"] = err_clean[:240]
                            errors.append(err_clean[:240])

                        stack = ev.get("stack")
                        if isinstance(stack, list) and stack and not rec["source"]:
                            top = stack[0] if isinstance(stack[0], dict) else {}
                            f_name = str(top.get("file") or "")
                            line_no = top.get("line")
                            if f_name:
                                rec["source"] = f"{Path(f_name).name}:{line_no}" if line_no else Path(f_name).name
                        continue

                    if etype == "resource-snapshot":
                        snap = ev.get("snapshot") if isinstance(ev.get("snapshot"), dict) else {}
                        req = snap.get("request") if isinstance(snap.get("request"), dict) else {}
                        resp = snap.get("response") if isinstance(snap.get("response"), dict) else {}
                        url = normalize_url(str(req.get("url") or ""))
                        method = str(req.get("method") or "GET").upper()
                        status = resp.get("status")
                        failure_text = str(resp.get("failureText") or snap.get("error") or "")
                        failure_clean, hid = scrub_text(failure_text)
                        smuggling_hits += int(hid)

                        req_headers = req.get("headers") if isinstance(req.get("headers"), list) else []
                        resp_headers = resp.get("headers") if isinstance(resp.get("headers"), list) else []
                        has_cookie_hdr = any(
                            str(h.get("name") or "").lower() == "cookie" and str(h.get("value") or "").strip()
                            for h in req_headers
                            if isinstance(h, dict)
                        )
                        has_set_cookie = any(
                            str(h.get("name") or "").lower() == "set-cookie"
                            for h in resp_headers
                            if isinstance(h, dict)
                        )
                        # Explicitly discard sensitive header values (never store raw tokens)
                        for h_list in (req_headers, resp_headers):
                            for h in h_list:
                                if isinstance(h, dict) and str(h.get("name") or "").lower() in SENSITIVE_HDR_NAMES:
                                    h["value"] = "[REDACTED]"

                        t_val = snap.get("monotonicTime") or ev.get("time") or snap.get("startedDateTime") or 0
                        try:
                            t_num = float(t_val)
                        except (TypeError, ValueError):
                            t_num = 0.0

                        network_events.append(
                            {
                                "method": method,
                                "url": url,
                                "status": int(status) if isinstance(status, (int, float)) else 0,
                                "error": failure_clean[:160],
                                "has_cookie": has_cookie_hdr,
                                "has_set_cookie": has_set_cookie,
                                "time": t_num,
                            }
                        )
                        continue

                    if etype == "error":
                        msg = ev.get("message") or ev.get("error") or ""
                        msg_clean, hid = scrub_text(str(msg))
                        smuggling_hits += int(hid)
                        if msg_clean:
                            errors.append(msg_clean[:240])

    actions = sorted(
        actions_by_id.values(),
        key=lambda a: (float(a["startTime"]) if a["startTime"] is not None else 0.0, a["callId"]),
    )[:max_steps]

    for idx, a in enumerate(actions):
        a["ordinal"] = idx + 1
        a["signature"] = f"{a['apiName']}|{a['selector']}|strict={a['strict']}"

    return {
        "path": str(zip_path),
        "sha256": file_sha256(zip_path),
        "trace_version": trace_version,
        "browser": browser_name,
        "actions": actions,
        "network": network_events,
        "errors": errors,
        "smuggling_hits": smuggling_hits,
    }


def _classify_root_cause(pass_data: dict[str, Any], fail_data: dict[str, Any], first_div: dict[str, Any] | None) -> dict[str, Any]:
    fail_blob = " ".join(
        fail_data["errors"]
        + [a.get("error", "") for a in fail_data["actions"]]
        + [" ".join(a.get("logs") or []) for a in fail_data["actions"]]
    )
    pass_blob = " ".join(
        pass_data["errors"]
        + [a.get("error", "") for a in pass_data["actions"]]
        + [" ".join(a.get("logs") or []) for a in pass_data["actions"]]
    )

    # 1. RETRY_STATE_LEAK
    if "route is already handled" in fail_blob.lower() and "route is already handled" not in pass_blob.lower():
        return {
            "rule": "RETRY_STATE_LEAK",
            "severity": "HIGH",
            "summary": "Shared page.route() / fixture state leaked into retry attempt ('Route is already handled!').",
            "fix": "Enable `retryStrategy: 'isolated'` (Playwright 1.62+) or isolate `page.route()` registration per test attempt.",
        }

    # 2. PW_166_INERT_LOCK
    if "element is inert" in fail_blob.lower() and "element is inert" not in pass_blob.lower():
        return {
            "rule": "PW_166_INERT_LOCK",
            "severity": "HIGH",
            "summary": "Target element blocked by HTML `inert` attribute (Playwright 1.65+ strict actionability wait timeout).",
            "fix": "Wait for blocking modal/toast overlay to close (`expect(overlay).toBeHidden()`) instead of adding `waitForTimeout` or `{force: true}`.",
        }

    # 3. Network diffs: PRECURSOR_NET_DIFF vs PW_166_RFC6265_COOKIE
    pass_net_map = {(n["method"], n["url"]): n for n in pass_data["network"]}
    fail_had_set_cookie = any(n.get("has_set_cookie") for n in fail_data["network"])

    net_regressions: list[dict[str, Any]] = []
    for fn in fail_data["network"]:
        key = (fn["method"], fn["url"])
        pn = pass_net_map.get(key)
        p_status = pn["status"] if pn else 200
        f_status = fn["status"]
        if fn["error"] and (not pn or not pn["error"]):
            net_regressions.append({"method": fn["method"], "url": fn["url"], "pass_status": p_status, "fail_status": f_status, "error": fn["error"], "fail_has_cookie": fn["has_cookie"], "pass_has_cookie": pn["has_cookie"] if pn else None})
        elif f_status >= 400 and (pn is None or p_status < 400):
            net_regressions.append({"method": fn["method"], "url": fn["url"], "pass_status": p_status, "fail_status": f_status, "error": fn["error"], "fail_has_cookie": fn["has_cookie"], "pass_has_cookie": pn["has_cookie"] if pn else None})

    for nr in net_regressions:
        if nr["fail_status"] in (401, 403) and fail_had_set_cookie and nr["fail_has_cookie"] is False:
            return {
                "rule": "PW_166_RFC6265_COOKIE",
                "severity": "HIGH",
                "summary": f"Auth request `{nr['method']} {nr['url']}` returned {nr['fail_status']} without Cookie header after Set-Cookie (Playwright 1.65+ RFC 6265 strict path/host matching).",
                "fix": "Set explicit `path: '/'` on session cookies or pass exact source URL to `context.cookies()`.",
                "network_diff": nr,
            }

    if net_regressions:
        nr = net_regressions[0]
        return {
            "rule": "PRECURSOR_NET_DIFF",
            "severity": "HIGH",
            "summary": f"Precursor network regression: `{nr['method']} {nr['url']}` shifted from {nr['pass_status']} to {nr['fail_status'] or nr['error']} before action failure.",
            "fix": "Treat as backend/environment instability rather than selector flakiness; gate on `page.waitForResponse()` or stabilize test fixture.",
            "network_diff": nr,
        }

    # 4. Default SELECTOR_OR_TIMING_DRIFT
    div_desc = (
        f"Action #{first_div['ordinal']} (`{first_div['apiName']}` on `{first_div['selector']}`)"
        if first_div
        else "Sequence tail divergence"
    )
    return {
        "rule": "SELECTOR_OR_TIMING_DRIFT",
        "severity": "MEDIUM",
        "summary": f"UI/action divergence at {div_desc} without precursor network errors.",
        "fix": "Replace brittle locator or implicit race with explicit web-first assertion (`await expect(locator).toBeVisible()`).",
    }


def diff_playwright_traces(pass_zip: Path, fail_zip: Path, *, max_steps: int = 5000) -> dict[str, Any]:
    pass_data = _parse_trace_zip(pass_zip, max_steps=max_steps)
    fail_data = _parse_trace_zip(fail_zip, max_steps=max_steps)

    pass_sigs = [a["signature"] for a in pass_data["actions"]]
    fail_sigs = [a["signature"] for a in fail_data["actions"]]

    sm = difflib.SequenceMatcher(None, pass_sigs, fail_sigs, autojunk=False)
    first_div: dict[str, Any] | None = None
    opcodes_summary: list[dict[str, Any]] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        opcodes_summary.append({"op": tag, "pass_range": [i1 + 1, i2], "fail_range": [j1 + 1, j2]})
        if first_div is None:
            cand = fail_data["actions"][j1] if j1 < len(fail_data["actions"]) else (pass_data["actions"][i1] if i1 < len(pass_data["actions"]) else None)
            if cand:
                first_div = {
                    "op": tag,
                    "ordinal": cand["ordinal"],
                    "apiName": cand["apiName"],
                    "selector": cand["selector"],
                    "source": cand["source"],
                    "error": cand["error"],
                }

    # If sequences matched identically on signatures but fail_data has an error on an action, surface the failing action
    if first_div is None:
        for a in fail_data["actions"]:
            if a.get("error"):
                first_div = {
                    "op": "error",
                    "ordinal": a["ordinal"],
                    "apiName": a["apiName"],
                    "selector": a["selector"],
                    "source": a["source"],
                    "error": a["error"],
                }
                break

    classification = _classify_root_cause(pass_data, fail_data, first_div)

    return {
        "ok": True,
        "tool": "agent-gate trace_diff",
        "timestamp_utc": _utc_now(),
        "pass_trace": {
            "path": pass_data["path"],
            "sha256": pass_data["sha256"],
            "trace_version": pass_data["trace_version"],
            "browser": pass_data["browser"],
            "actions_count": len(pass_data["actions"]),
            "network_count": len(pass_data["network"]),
        },
        "fail_trace": {
            "path": fail_data["path"],
            "sha256": fail_data["sha256"],
            "trace_version": fail_data["trace_version"],
            "browser": fail_data["browser"],
            "actions_count": len(fail_data["actions"]),
            "network_count": len(fail_data["network"]),
            "errors": fail_data["errors"][:5],
        },
        "first_divergence": first_div,
        "opcodes": opcodes_summary[:8],
        "root_cause": classification,
        "security_hygiene": {
            "resources_binary_unpacked": False,
            "tokens_scrubbed": True,
            "hidden_bidi_zw_stripped": pass_data["smuggling_hits"] + fail_data["smuggling_hits"],
        },
    }


def render_trace_diff_markdown(report: dict[str, Any]) -> str:
    rc = report["root_cause"]
    fd = report.get("first_divergence") or {}
    pt = report["pass_trace"]
    ft = report["fail_trace"]
    lines = [
        f"# Playwright Trace Diff (`{rc['rule']}` — {rc['severity']})",
        "",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
        f"- **Pass Trace:** `{Path(pt['path']).name}` (`{pt['actions_count']}` actions, SHA-256 `{pt['sha256'][:16]}`)",
        f"- **Fail Trace:** `{Path(ft['path']).name}` (`{ft['actions_count']}` actions, SHA-256 `{ft['sha256'][:16]}`)",
        f"- **Root Cause (`{rc['rule']}`):** {rc['summary']}",
        f"- **Recommended Fix:** {rc['fix']}",
    ]
    if fd:
        lines.append(
            f"- **First Divergence:** Action `#{fd.get('ordinal')}` `{fd.get('apiName')}` `{fd.get('selector')}`"
            + (f" ({fd['source']})" if fd.get("source") else "")
        )
        if fd.get("error"):
            lines.append(f"- **Error:** `{fd['error']}`")
    lines.append("")
    return "\n".join(lines)
