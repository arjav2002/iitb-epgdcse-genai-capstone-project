import asyncio
import json
import logging
import os
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote

import psycopg
import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import StructuredTool
from langchain_core.utils.function_calling import convert_to_openai_tool
from pydantic import Field

from capstone.graph import Models
from capstone.settings import Settings, load_settings
from capstone.skills import Skill
from capstone.workflow import Agent
from capstone.workflows import FixedPath, SingleAgent, Supervisor

ROOT = Path(__file__).resolve().parents[1]


LOOKUP = {"researcher": Agent("Finds and cites evidence.", "Cite each finding.", ("lookup",))}
"""One test agent, with the example `lookup` tool."""


class Fixed(FixedPath):
    AGENTS = LOOKUP
    SKILLS = {}


class Single(SingleAgent):
    AGENTS = LOOKUP
    SKILLS = {}


class Supervised(Supervisor):
    AGENTS = LOOKUP
    SKILLS = {}


class SKILLED(Single):
    """`Single`, whose agent loads `lookup` with the `research` skill."""

    SKILLS = {"research": Skill("Find passages.", ("lookup",))}


class ScriptedModel(BaseChatModel):
    """A fake chat model. Each agent binds one typed output tool, for example `Plan`.

    `script[output]` is a queue of replies for the agents with that output. A reply is either
    the output's arguments, `{"call": tool, "args": {...}}` for a tool call,
    `{"calls": [(tool, args), ...]}` for several tool calls, `{"text": ...}` for a reply in plain
    text, or an exception.

    LangMem binds tools too: its store manager binds `PatchDoc`, the schema (for example
    `Triple`), and `RemoveDoc`; its prompt optimizer binds `Classify` and `GeneralResponse`."""

    script: dict[str, list[Any]] = Field(default_factory=dict)
    bound: list[str] = Field(default_factory=list)
    seen: list[str] = Field(default_factory=list)
    received: list[list] = Field(default_factory=list)
    """The messages of each call, in the same order as `seen`."""
    offered: list[list[str]] = Field(default_factory=list)
    """The tools bound for each call, in the same order as `seen`."""

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools, **kwargs):
        names = [convert_to_openai_tool(t)["function"]["name"] for t in tools]
        # A RunnableBinding, as a real chat model returns: trustcall needs one.
        return self.model_copy(update={"bound": names}).bind()

    def with_structured_output(self, schema, **kwargs):
        name = schema if isinstance(schema, str) else schema.__name__
        model = self.model_copy(update={"bound": [name]})
        return model | (lambda message: message.tool_calls[0]["args"])

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        output = next((n for n in self.bound if n in self.script), None)
        if output is None or not self.script[output]:
            raise AssertionError(f"no script for tools {self.bound}")
        self.seen.append(output)
        self.received.append(list(messages))
        self.offered.append(list(self.bound))
        reply = self.script[output].pop(0)
        if isinstance(reply, Exception):
            raise reply
        usage = None
        if "usage" in reply:  # the token usage of this reply, as `{"total_tokens": n}`
            reply = dict(reply)
            total = reply.pop("usage")["total_tokens"]
            usage = {"input_tokens": total - 10, "output_tokens": 10, "total_tokens": total}
        if "text" in reply:
            return ChatResult(generations=[ChatGeneration(message=AIMessage(reply["text"]))])
        if "calls" in reply:
            pairs = reply["calls"]
        else:
            pairs = [(reply["call"], reply["args"]) if "call" in reply else (output, reply)]
        calls = [
            {"name": name, "args": args, "id": f"call-{len(self.seen)}-{i}", "type": "tool_call"}
            for i, (name, args) in enumerate(pairs)
        ]
        message = AIMessage(content="", tool_calls=calls, usage_metadata=usage)
        return ChatResult(generations=[ChatGeneration(message=message)])


PLAN = {"steps": ["researcher: find evidence"]}
CITE = {"passage_id": "p1", "verbatim_quote": "About topic"}
"""A valid citation after `lookup(query="topic")`, which returns passage p1, "About topic"."""
REPORT = {"findings": ["evidence found"], "citations": [CITE], "gaps": []}
NO_OBJECTIONS = {"objections": []}
ACTION = {"tool": "record", "arguments": {"title": "Decision one"}}


def result(answer="The answer.", citations=(), action=None, **extra):
    return {"answer": answer, "citations": list(citations), "action": action, **extra}


TEST_DATABASE = os.environ.get(
    "CAPSTONE_TEST_DATABASE", "postgresql://capstone@localhost:1465/capstone_test"
)
"""The tests use Postgres, as the engine does. Each test gets its own schema in this database.
The database needs the `vector` extension (`CREATE EXTENSION vector`, as a superuser)."""


if sys.platform == "win32":

    def pytest_asyncio_loop_factories(config, item):
        # psycopg's async connections cannot use the Windows default (Proactor) event loop.
        return {"selector": asyncio.SelectorEventLoop}


@pytest.fixture
def database():
    """A Postgres URL whose tables go in a new schema, dropped after the test."""
    schema = f"test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(TEST_DATABASE, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    sep = "&" if "?" in TEST_DATABASE else "?"
    yield f"{TEST_DATABASE}{sep}options={quote(f'-c search_path={schema},public')}"
    with psycopg.connect(TEST_DATABASE, autocommit=True) as conn:
        conn.execute(f"DROP SCHEMA {schema} CASCADE")


@pytest.fixture
def settings(database):
    def make(**changes):
        data = load_settings(ROOT / "configs" / "cve.json").model_dump()
        data["database"] = database
        data["servers"] = {}
        data["policies"] = []
        data["reviewer_argument"] = ""
        data["models"]["guard"] = ""
        data["guardrails"]["scope"] = ""
        data["workflow"] = "conftest:Supervised"
        data["action_tools"] = ["record"]
        data["approval_argument"] = "approval"
        data["features"]["reflexion"] = False
        data["features"]["session_upkeep"] = False
        data["memory"]["index"] = None
        data["checkpoint_log"] = ""
        # Most scripted answers here have no citations; the tests of that rule turn it on.
        data["evidence"]["answer_needs_citation"] = False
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


def requires_citations(state: dict, tools: dict) -> list[str]:
    """A policy rule for the tests: an answer must cite evidence."""
    return [] if state.get("result", {}).get("citations") else ["answer_has_no_citations"]


class Events(logging.Handler):
    """Collects the engine's log events as (event, fields)."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.seen = []

    def emit(self, record):
        fields = json.loads(record.getMessage())
        for key in ("at", "level", "logger"):
            fields.pop(key)
        self.seen.append((fields.pop("event"), fields))


@pytest.fixture
def events():
    logger, handler = logging.getLogger("capstone"), Events()
    level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    yield handler.seen
    logger.removeHandler(handler)
    logger.setLevel(level)
