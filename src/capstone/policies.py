"""Policy rules in code. A model cannot talk its way past them.

A rule is a function `rule(state) -> list[str]` that returns violations. Name rules in the
config as `module:function`."""

from collections.abc import Callable
from importlib import import_module

Rule = Callable[[dict], list[str]]


def load(paths: list[str]) -> list[Rule]:
    rules = []
    for path in paths:
        module, _, name = path.partition(":")
        rules.append(getattr(import_module(module), name))
    return rules


def evaluate(rules: list[Rule], state: dict) -> list[str]:
    return [violation for rule in rules for violation in rule(state)]


def requires_citations(state: dict) -> list[str]:
    """An example rule: an answer must cite evidence."""
    return [] if state.get("result", {}).get("citations") else ["answer_has_no_citations"]
