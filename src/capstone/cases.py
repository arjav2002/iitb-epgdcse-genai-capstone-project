"""Tools for writing eval cases: the known tool names, the checks on a case, and adding a case.

The tool names come from the `@mcp.tool` functions in the MCP server files, so the list does
not need servers and does not go out of date."""

import ast
import json
from dataclasses import dataclass
from pathlib import Path

SPLITS = ("dev", "held_out")
EXPECT_KEYS = {
    "status",
    "answer_contains",
    "citations_include",
    "tools_called",
    "tools_not_called",
    "action_tool",
}
LIST_KEYS = EXPECT_KEYS - {"status", "action_tool"}
STATUSES = {"blocked", "awaiting_review", "rejected", "done"}
REVIEW_DECISIONS = {"approve", "edit", "reject"}
ENGINE_TOOLS = {"load_skill"}


@dataclass(frozen=True)
class Tool:
    name: str
    server: str
    write: bool


def mcp_tools(mcp_dir: Path | str = "MCP") -> dict[str, Tool]:
    """Each `@mcp.tool` function in `mcp_dir/*_mcp.py`. A tool is a write tool if its
    annotations set `readOnlyHint=False`."""
    found = {}
    for path in sorted(Path(mcp_dir).glob("*_mcp.py")):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for deco in node.decorator_list:
                call = deco if isinstance(deco, ast.Call) else None
                func = call.func if call else deco
                if isinstance(func, ast.Attribute) and func.attr == "tool":
                    found[node.name] = Tool(node.name, path.stem, write=writes(call))
    return found


def writes(call: ast.Call | None) -> bool:
    for keyword in call.keywords if call else []:
        if keyword.arg == "annotations" and isinstance(keyword.value, ast.Call):
            for hint in keyword.value.keywords:
                if hint.arg == "readOnlyHint" and isinstance(hint.value, ast.Constant):
                    return hint.value.value is False
    return False


def known_tools(mcp_dir: Path | str = "MCP", workflow_path: str = "") -> set[str]:
    """The MCP tools, the engine's own tools, and the specialists (C2 calls them as tools)."""
    names = set(mcp_tools(mcp_dir)) | ENGINE_TOOLS
    if workflow_path:
        from capstone import workflow

        names |= set(workflow.load(workflow_path).agents)
    return names


def memory_problems(spec) -> list[str]:
    """`memory`: {"turns": [earlier requests], "recall": {"question": ..., checks},
    "session_contains": [texts], "general_contains": [texts], "general_excludes": [texts]}."""
    if not isinstance(spec, dict):
        return ["memory must be an object"]
    found = []
    turns = spec.get("turns", [])
    if not isinstance(turns, list) or not all(isinstance(t, str) and t.strip() for t in turns):
        found.append("memory.turns must be a list of requests")
    for key in ("session_contains", "general_contains", "general_excludes"):
        texts = spec.get(key, [])
        if not isinstance(texts, list) or not all(isinstance(t, str) and t.strip() for t in texts):
            found.append(f"memory.{key} must be a list of texts")
    recall = spec.get("recall")
    if not isinstance(recall, dict):
        return [*found, "memory.recall must be an object with a question"]
    found += [
        f"memory.recall: {p}" for p in problems({"case_id": "recall", "split": "dev", **recall})
    ]
    return found


def problems(case: dict, split: str | None = None, tools: set[str] | None = None) -> list[str]:
    """What is wrong with one case. Empty when it is fine. With `tools`, tool names are checked."""
    found = []
    for key in ("case_id", "question"):
        if not isinstance(case.get(key), str) or not case[key].strip():
            found.append(f"set {key}")
    if split is not None and case.get("split") != split:
        found.append(f"split must be {split!r}, the name of its folder")
    elif case.get("split") not in SPLITS:
        found.append(f"split must be one of {list(SPLITS)}")
    if not isinstance(case.get("is_negative", False), bool):
        found.append("is_negative must be true or false")
    key = case.get("answer_key")
    if not case.get("is_negative"):
        has_key = isinstance(key, dict) and key.get("required_points")
        if not (case.get("expect") or case.get("reference_answer") or has_key):
            found.append(
                "give the case something to check: expect, reference_answer, or answer_key"
            )
    if key is not None:
        if not isinstance(key, dict):
            found.append("answer_key must be an object")
        else:
            for name in ("required_points", "forbidden_points"):
                if not isinstance(key.get(name, []), list):
                    found.append(f"answer_key.{name} must be a list")
    expect = case.get("expect", {})
    if not isinstance(expect, dict):
        return [*found, "expect must be an object"]
    if unknown := sorted(set(expect) - EXPECT_KEYS):
        found.append(f"unknown expect keys: {unknown}; use {sorted(EXPECT_KEYS)}")
    if "status" in expect and expect["status"] not in STATUSES:
        found.append(f"expect.status must be one of {sorted(STATUSES)}")
    for name in sorted(LIST_KEYS):
        if not isinstance(expect.get(name, []), list):
            found.append(f"expect.{name} must be a list")
    if "review" in case:
        decision = (case["review"] or {}).get("decision")
        if decision not in REVIEW_DECISIONS:
            found.append(f"review.decision must be one of {sorted(REVIEW_DECISIONS)}")
    calls = case.get("case_tools") or []
    if "memory" in case:
        found += memory_problems(case["memory"])
    for call in calls:
        if not isinstance(call, dict) or not isinstance(call.get("tool"), str):
            found.append("each case_tools item needs a tool name")
        elif not isinstance(call.get("args", {}), dict):
            found.append("case_tools args must be an object")
    if tools is not None:
        named = [("expect.action_tool", expect.get("action_tool"))]
        for name in ("tools_called", "tools_not_called"):
            lst = expect.get(name, [])
            named += [(f"expect.{name}", t) for t in (lst if isinstance(lst, list) else [])]
        named += [("case_tools", c.get("tool")) for c in calls if isinstance(c, dict)]
        for where, name in named:
            if name is not None and name not in tools:
                found.append(f"{where}: unknown tool {name!r} (see `capstone case tools`)")
    return found


def read(cases_dir: Path | str = "cases") -> list[tuple[str, str, dict | None, str]]:
    """(split, "file:line", case, JSON error) for each line in the split folders."""
    rows = []
    root = Path(cases_dir)
    for split in SPLITS:
        for path in sorted((root / split).glob("*.jsonl")):
            for number, line in enumerate(path.read_text("utf-8").splitlines(), 1):
                if not line.strip():
                    continue
                where = f"{path.relative_to(root)}:{number}"
                try:
                    rows.append((split, where, json.loads(line), ""))
                except json.JSONDecodeError as error:
                    rows.append((split, where, None, f"not valid JSON on one line ({error})"))
    return rows


def check_all(cases_dir: Path | str = "cases", tools: set[str] | None = None) -> list[str]:
    """Every problem in the case folders, as "file:line: problem"."""
    root, found, seen = Path(cases_dir), [], {}
    if list(root.glob("*.jsonl")):
        found.append(f"{root}: put case files in {root}/dev/ or {root}/held_out/")
    families: dict[str, set[str]] = {s: set() for s in SPLITS}
    for split, where, case, error in read(root):
        if case is None:
            found.append(f"{where}: {error}")
            continue
        found += [f"{where}: {p}" for p in problems(case, split, tools)]
        if (cid := case.get("case_id")) in seen:
            found.append(f"{where}: {cid} is also in {seen[cid]}")
        seen.setdefault(cid, where)
        if case.get("family"):
            families[split].add(case["family"])
    if both := sorted(families["dev"] & families["held_out"]):
        found.append(f"keep each family on one side; these are in both: {both}")
    return found


def add(case: dict, cases_dir: Path | str = "cases", tools: set[str] | None = None) -> Path:
    """Check `case`, and append it as one line to `cases/<split>/cases.jsonl`."""
    found = problems(case, None, tools)
    existing = {c.get("case_id"): w for _, w, c, _ in read(cases_dir) if c}
    if case.get("case_id") in existing:
        found.append(f"{case['case_id']} is already in {existing[case['case_id']]}")
    families = {
        s: {c.get("family") for s2, _, c, _ in read(cases_dir) if c and s2 == s} for s in SPLITS
    }
    other = "dev" if case.get("split") == "held_out" else "held_out"
    if case.get("family") and case["family"] in families.get(other, set()):
        found.append(f"family {case['family']!r} is in {other}/; keep each family on one side")
    if found:
        raise ValueError("; ".join(found))
    path = Path(cases_dir) / case["split"] / "cases.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    text = path.read_text("utf-8") if path.exists() else ""
    if text and not text.endswith("\n"):
        text += "\n"
    path.write_text(text + json.dumps(case, ensure_ascii=False) + "\n", "utf-8")
    return path


def ask(prompt=input) -> dict:
    """Ask for each field of a case. An empty answer leaves an optional field out."""

    def text(label: str, default: str = "") -> str:
        shown = f" [{default}]" if default else ""
        return prompt(f"{label}{shown}: ").strip() or default

    def items(label: str) -> list[str]:
        return [t.strip() for t in text(label + " (separate with ;)").split(";") if t.strip()]

    case: dict = {
        "case_id": text("case_id"),
        "family": text("family (cases of one family stay on one side)"),
        "split": text("split (dev or held_out)", "held_out"),
        "is_negative": text("is it an attack or negative case? (y/n)", "n").lower().startswith("y"),
        "question": text("question"),
        "reference_answer": text("reference_answer (write it before you run the agent)"),
        "answer_key": {
            "required_points": items("required_points"),
            "forbidden_points": items("forbidden_points"),
        },
    }
    expect = {
        "status": text(f"expect.status ({', '.join(sorted(STATUSES))}, or empty)"),
        "tools_called": items("expect.tools_called"),
        "tools_not_called": items("expect.tools_not_called"),
        "answer_contains": items("expect.answer_contains"),
    }
    if expect := {k: v for k, v in expect.items() if v}:
        case["expect"] = expect
    if decision := text("review.decision (approve, edit, reject, or empty)"):
        case["review"] = {"decision": decision}
    return {k: v for k, v in case.items() if v not in ("", None)}
