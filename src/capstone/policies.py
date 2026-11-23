"""Policy rules in code. A model cannot talk its way past them.

A rule is a function `rule(state, tools)` that returns the violations as `list[str]`, or a
`Verdict` with violations and notes for the reviewer. It can be async. `tools` holds only the
read tools, by name, so a rule can read facts but cannot write. Name rules in the config as
`module:function`."""

import inspect
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import import_module
from typing import Any

from langchain_core.tools import BaseTool

from capstone.tools import is_write


@dataclass
class Verdict:
    violations: list[str] = field(default_factory=list)
    """Each violation blocks the run."""
    notes: list[str] = field(default_factory=list)
    """The reviewer sees the notes with the action. They do not block."""


Rule = Callable[[dict, dict[str, BaseTool]], Any]


def load(paths: list[str]) -> list[Rule]:
    rules = []
    for path in paths:
        module, _, name = path.partition(":")
        rules.append(getattr(import_module(module), name))
    return rules


async def evaluate(rules: list[Rule], state: dict, tools: list[BaseTool]) -> Verdict:
    readable = {t.name: t for t in tools if not is_write(t)}
    verdict = Verdict()
    for rule in rules:
        found = rule(state, readable)
        if inspect.isawaitable(found):
            found = await found
        if isinstance(found, Verdict):
            verdict.violations += found.violations
            verdict.notes += found.notes
        else:
            verdict.violations += list(found)
    return verdict


def payload(output: Any) -> Any:
    """The JSON value in a tool result: a string, or MCP text content blocks."""
    if isinstance(output, list | tuple):
        output = "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in output)
    if isinstance(output, str):
        try:
            return json.loads(output)
        except ValueError:
            return output
    return output


def requires_citations(state: dict, tools: dict[str, BaseTool]) -> list[str]:
    """An example rule: an answer must cite evidence."""
    return [] if state.get("result", {}).get("citations") else ["answer_has_no_citations"]
