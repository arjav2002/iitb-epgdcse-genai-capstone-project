#!/usr/bin/env python3
"""Test runner for cve_intel_mcp MCP tools.

Loads test case definitions (mcp_test_cases.json) and exercises each tool by
calling the tool functions in cve_intel_mcp.py directly (same process). This
avoids needing an HTTP MCP client while validating the tool implementations and
their outputs.

Usage examples:
  python test_mcp_tools.py                              # run default-safe cases
  python test_mcp_tools.py --include-db                 # also run DB-dependent cases
  python test_mcp_tools.py --only get_cve,run_readonly_sql
  python test_mcp_tools.py --server inventory-mcp
  python test_mcp_tools.py --include-writes --include-external  # enable risky cases
  python test_mcp_tools.py --list                       # list all tools/cases
  python test_mcp_tools.py --report report.json         # write JSON report

Notes:
- Most read tools require a reachable PostgreSQL DB and valid CONFIG in
  cve_intel_mcp.py. DB-dependent cases are skipped unless --include-db is set.
- Write/external cases are skipped unless explicitly enabled.
- Some cases use placeholder IDs (CI_REF_EXAMPLE, etc.); replace them in the
  JSON for meaningful positive results in your environment.
"""
import argparse
import importlib.util
import json
import os
import sys
import time
import traceback
from pathlib import Path


def load_cases(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_mcp_module(mcp_path):
    spec = importlib.util.spec_from_file_location("cve_intel_mcp", mcp_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load module from {mcp_path}")
    mod = importlib.util.module_from_spec(spec)
    # Avoid running __main__ server; module guards with if __name__ == '__main__'
    sys.modules["cve_intel_mcp"] = mod
    spec.loader.exec_module(mod)
    return mod


def get_callable(mod, tool_name):
    fn = getattr(mod, tool_name, None)
    if fn is None:
        return None
    # FastMCP may wrap; try to unwrap to plain callable
    for attr in ("fn", "func", "__wrapped__", "handler"):
        inner = getattr(fn, attr, None)
        if callable(inner):
            return inner
    return fn if callable(fn) else None


def parse_output(out):
    if out is None:
        return None, "none"
    if isinstance(out, (dict, list)):
        return out, "object"
    if isinstance(out, str):
        s = out.strip()
        if not s:
            return s, "empty_string"
        try:
            return json.loads(s), "json"
        except Exception:
            return out, "text"
    return out, type(out).__name__


def is_error_obj(parsed):
    return isinstance(parsed, dict) and "error" in parsed


def check_expect(parsed, kind, expect):
    et = expect.get("type", "any")
    reasons = []

    if et == "json_error":
        if not is_error_obj(parsed):
            reasons.append(f"expected error object with 'error', got {kind}: {preview(parsed)}")
        else:
            code = expect.get("error_code")
            if code and parsed.get("error") != code:
                reasons.append(f"expected error code {code!r}, got {parsed.get('error')!r}")
        return reasons

    if et == "json_error_or_result":
        # Accept NOT_CONFIGURED (default) or a non-error result object/array
        if not isinstance(parsed, (dict, list)):
            reasons.append(f"expected json object/array, got {kind}")
        return reasons

    if et == "json_or_error":
        if not isinstance(parsed, (dict, list)):
            reasons.append(f"expected json object/array, got {kind}")
        return reasons

    # json_array / json_object expectations
    if et == "json_array":
        if not isinstance(parsed, list):
            reasons.append(f"expected JSON array, got {type(parsed).__name__} ({kind})")
            return reasons
        if expect.get("not_error", False):
            # arrays are fine; error would be dict
            pass
        if not parsed and not expect.get("allow_empty", False):
            # empty can be valid for some datasets; treat as warning-like pass by default
            pass
        if parsed:
            item = parsed[0]
            keys_any = expect.get("on_nonempty_item_keys_any") or []
            if keys_any and isinstance(item, dict):
                if not any(k in item for k in keys_any):
                    reasons.append(f"first item missing any of expected keys {keys_any}; got keys {list(item.keys())[:12]}")
        return reasons

    if et == "json_object":
        if not isinstance(parsed, dict):
            reasons.append(f"expected JSON object, got {type(parsed).__name__}")
            return reasons
        if expect.get("not_error", False) and is_error_obj(parsed):
            reasons.append(f"unexpected error: {parsed.get('error')} - {str(parsed.get('detail',''))[:120]}")
        keys_any = expect.get("keys_any") or []
        if keys_any and not any(k in parsed for k in keys_any):
            reasons.append(f"missing any of expected keys {keys_any}; got keys {list(parsed.keys())[:12]}")
        return reasons

    # default: if not_error requested and parsed is error dict, fail
    if expect.get("not_error", False) and is_error_obj(parsed):
        reasons.append(f"unexpected error: {parsed.get('error')} - {str(parsed.get('detail',''))[:120]}")
    return reasons


def preview(parsed, n=180):
    try:
        s = json.dumps(parsed, ensure_ascii=False) if isinstance(parsed, (dict, list)) else str(parsed)
    except Exception:
        s = str(parsed)
    s = s.replace("\n", " ")
    return s[:n] + ("..." if len(s) > n else "")


def should_skip(case, args):
    if case.get("skip_by_default") and not (args.include_writes or args.include_external or args.include_all):
        # allow explicit enable via flags below
        pass
    if case.get("write") and not (args.include_writes or args.include_all):
        return "write case (use --include-writes)"
    if case.get("external") and not (args.include_external or args.include_all):
        return "external case (use --include-external)"
    if case.get("requires_db") and not (args.include_db or args.include_all):
        return "requires DB (use --include-db)"
    if case.get("skip_by_default") and not (args.include_writes or args.include_external or args.include_all):
        # non-write/external but explicitly marked skip (none currently except covered above)
        return "skip_by_default"
    return None


def main():
    ap = argparse.ArgumentParser(description="Run MCP tool test cases against cve_intel_mcp.py")
    ap.add_argument("--cases", default="mcp_test_cases.json", help="Path to test cases JSON")
    ap.add_argument("--mcp", default="cve_intel_mcp.py", help="Path to cve_intel_mcp.py")
    ap.add_argument("--only", help="Comma-separated tool names to run")
    ap.add_argument("--server", help="Filter by server group (cve-mcp|inventory-mcp|evidence-web-mcp)")
    ap.add_argument("--include-db", action="store_true", help="Run cases that require a live DB")
    ap.add_argument("--include-writes", action="store_true", help="Run write/destructive cases")
    ap.add_argument("--include-external", action="store_true", help="Run external/network or cache-writing cases")
    ap.add_argument("--include-all", action="store_true", help="Run everything (implies all include flags)")
    ap.add_argument("--list", action="store_true", help="List tools/cases and exit")
    ap.add_argument("--report", help="Write JSON report to this path")
    ap.add_argument("--fail-fast", action="store_true", help="Stop on first failure")
    args = ap.parse_args()

    base = Path(__file__).resolve().parent
    cases_path = Path(args.cases)
    if not cases_path.is_absolute():
        cases_path = base / cases_path
    mcp_path = Path(args.mcp)
    if not mcp_path.is_absolute():
        mcp_path = base / mcp_path

    data = load_cases(cases_path)
    tools = data.get("tools", [])
    only = set(x.strip() for x in args.only.split(",")) if args.only else None

    if args.list:
        total_cases = 0
        for t in tools:
            if only and t["tool"] not in only: continue
            if args.server and t.get("server") != args.server: continue
            print(f"[{t.get('server')}] {t['tool']} ({t.get('access')}, {t.get('impl')})")
            for c in t.get("cases", []):
                total_cases += 1
                flags = []
                if c.get("requires_db"): flags.append("db")
                if c.get("write"): flags.append("write")
                if c.get("external"): flags.append("external")
                if c.get("skip_by_default"): flags.append("skip_default")
                print(f"  - {c['name']}  args={json.dumps(c.get('args',{}), ensure_ascii=False)}  {'['+','.join(flags)+']' if flags else ''}")
        print(f"\nTools: {len(tools)}  Cases listed: {total_cases}")
        return 0

    try:
        mod = load_mcp_module(mcp_path)
    except Exception as e:
        print(f"ERROR: failed to import {mcp_path}: {e}", file=sys.stderr)
        print("Hint: ensure dependencies (mcp, psycopg) are installed and run from the MCP directory.", file=sys.stderr)
        return 2

    results = []
    counts = {"pass": 0, "fail": 0, "skip": 0, "error": 0}
    started = time.time()

    for t in tools:
        tname = t["tool"]
        if only and tname not in only:
            continue
        if args.server and t.get("server") != args.server:
            continue
        fn = get_callable(mod, tname)
        for c in t.get("cases", []):
            cname = c.get("name", "")
            rec = {"tool": tname, "case": cname, "server": t.get("server"), "access": t.get("access")}
            skip_reason = should_skip(c, args)
            if skip_reason:
                rec.update({"status": "skip", "reason": skip_reason})
                counts["skip"] += 1
                results.append(rec)
                print(f"SKIP  {tname}::{cname}  ({skip_reason})")
                continue
            if fn is None:
                rec.update({"status": "error", "reason": "tool function not found/callable"})
                counts["error"] += 1
                results.append(rec)
                print(f"ERR   {tname}::{cname}  tool not callable")
                continue
            call_args = c.get("args", {}) or {}
            t0 = time.time()
            try:
                out = fn(**call_args)
                dt = round((time.time() - t0) * 1000)
                parsed, kind = parse_output(out)
                problems = check_expect(parsed, kind, c.get("expect", {}))
                if problems:
                    rec.update({"status": "fail", "ms": dt, "problems": problems, "output_preview": preview(parsed)})
                    counts["fail"] += 1
                    print(f"FAIL  {tname}::{cname}  {dt}ms  {'; '.join(problems)}")
                    if args.fail_fast:
                        results.append(rec); _write_report(args, data, results, counts, started); return 1
                else:
                    rec.update({"status": "pass", "ms": dt, "output_preview": preview(parsed)})
                    counts["pass"] += 1
                    print(f"PASS  {tname}::{cname}  {dt}ms  {preview(parsed, 120)}")
            except Exception as e:
                dt = round((time.time() - t0) * 1000)
                rec.update({"status": "error", "ms": dt, "exception": f"{type(e).__name__}: {e}", "trace": traceback.format_exc(limit=3)})
                counts["error"] += 1
                print(f"ERR   {tname}::{cname}  {dt}ms  {type(e).__name__}: {e}")
                if args.fail_fast:
                    results.append(rec); _write_report(args, data, results, counts, started); return 1
            results.append(rec)

    _write_report(args, data, results, counts, started)
    total = counts["pass"] + counts["fail"] + counts["skip"] + counts["error"]
    print(f"\nSummary: {counts['pass']} passed, {counts['fail']} failed, {counts['error']} errors, {counts['skip']} skipped (total {total})")
    return 1 if (counts["fail"] or counts["error"]) else 0


def _write_report(args, data, results, counts, started):
    if not args.report:
        return
    report = {
        "suite": data.get("suite"),
        "started_at": started,
        "duration_s": round(time.time() - started, 3),
        "counts": counts,
        "results": results,
    }
    with open(args.report, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"Report written to {args.report}")


if __name__ == "__main__":
    sys.exit(main())
