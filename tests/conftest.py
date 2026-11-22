import dataclasses
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import StructuredTool
from pydantic import Field

from capstone import team
from capstone.graph import Models
from capstone.settings import Settings, load_settings

ROOT = Path(__file__).resolve().parents[1]
TEAM = dataclasses.replace(
    team.TEAM,
    agents={
        **team.TEAM.agents,
        "researcher": dataclasses.replace(team.TEAM.agents["researcher"], tools=("lookup",)),
    },
)
"""The neutral team, with the example `lookup` tool for the researcher."""


class ScriptedModel(BaseChatModel):
    """A fake chat model. Each agent binds one typed output tool, for example `Plan`.

    `script[output]` is a queue of replies for the agents with that output. A reply is either
    the output's arguments, `{"call": tool, "args": {...}}` for a tool call, or an exception."""

    script: dict[str, list[Any]] = Field(default_factory=dict)
    bound: list[str] = Field(default_factory=list)
    seen: list[str] = Field(default_factory=list)
    received: list[list] = Field(default_factory=list)
    """The messages of each call, in the same order as `seen`."""

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools, **kwargs):
        names = [getattr(t, "name", None) or t.get("name") or t["function"]["name"] for t in tools]
        return self.model_copy(update={"bound": names})

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        output = next((n for n in self.bound if n in self.script), None)
        if output is None:
            raise AssertionError(f"no script for tools {self.bound}")
        self.seen.append(output)
        self.received.append(list(messages))
        reply = self.script[output].pop(0)
        if isinstance(reply, Exception):
            raise reply
        name, args = (reply["call"], reply["args"]) if "call" in reply else (output, reply)
        call = {"name": name, "args": args, "id": f"call-{len(self.seen)}", "type": "tool_call"}
        message = AIMessage(content="", tool_calls=[call])
        return ChatResult(generations=[ChatGeneration(message=message)])


PLAN = {"steps": ["researcher: find evidence"], "assumptions": []}
CITE = {"passage_id": "p1", "quote": "About topic"}
"""A valid citation after `lookup(query="topic")`, which returns passage p1, "About topic"."""
REPORT = {"findings": ["evidence found"], "citations": [CITE], "gaps": []}
NO_OBJECTIONS = {"objections": []}
ACTION = {"tool": "record", "arguments": {"title": "Decision one"}}


def result(answer="The answer.", citations=(), action=None, **extra):
    return {"answer": answer, "citations": list(citations), "action": action, **extra}


@pytest.fixture
def settings(tmp_path):
    def make(**changes):
        data = load_settings(ROOT / "configs" / "base.json").model_dump()
        data["database"] = str(tmp_path / "test.sqlite")
        data["team"] = "conftest:TEAM"
        data["action_tools"] = ["record"]
        data["approval_argument"] = "approval"
        data["features"]["reflexion"] = False
        for key, value in changes.items():
            if isinstance(value, dict) and isinstance(data.get(key), dict):
                data[key] = {**data[key], **value}
            else:
                data[key] = value
        return Settings.model_validate(data)

    return make


@pytest.fixture
def local_tools():
    """In-process copies of the example tools, with the same MCP annotations."""
    written: list[dict] = []

    def lookup(query: str) -> str:
        """Find passages for a query."""
        return json.dumps({"data": [{"id": "p1", "text": f"About {query}"}], "error": None})

    def record(title: str, approval: str = "") -> str:
        """Save a decision record."""
        written.append({"title": title, "approval": approval})
        return json.dumps({"data": {"saved": title}, "error": None})

    tools = [
        StructuredTool.from_function(lookup, metadata={"readOnlyHint": True}),
        StructuredTool.from_function(record, metadata={"readOnlyHint": False}),
    ]
    return tools, written


@pytest.fixture
def scripted():
    def make(**script):
        return Models(default=ScriptedModel(script={k: list(v) for k, v in script.items()}))

    return make


@pytest.fixture
def example_server():
    return {
        "example": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(ROOT / "tests" / "example_server.py")],
        }
    }
