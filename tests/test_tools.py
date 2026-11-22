import json
from types import SimpleNamespace

from conftest import NO_OBJECTIONS, PLAN, result
from langchain_core.messages import ToolMessage
from langchain_core.tools import StructuredTool

from capstone.runtime import open_engine
from capstone.tools import ToolHooks, agent_tools, is_write, load_tools, mark_read


async def test_mcp_tools_load_from_config_with_read_and_write_marks(settings, example_server):
    tools = await load_tools(settings(servers=example_server))
    by_name = {t.name: t for t in tools}
    assert set(by_name) == {"lookup", "record"}
    assert not is_write(by_name["lookup"]) and is_write(by_name["record"])
    assert [t.name for t in agent_tools(tools, ["lookup", "record"])] == ["lookup"]


async def test_mcp_tool_errors_are_structured_results(settings, example_server):
    tools = {t.name: t for t in await load_tools(settings(servers=example_server))}
    content = await tools["lookup"].ainvoke({"query": "fail"})
    assert json.loads(content[0]["text"])["error"] == "lookup_unavailable"
    content = await tools["lookup"].ainvoke({"query": "topic"})
    assert json.loads(content[0]["text"])["data"][0]["id"] == "p1"


async def test_no_servers_means_no_tools(settings):
    assert await load_tools(settings(servers={})) == []


def tool(name, read):
    return StructuredTool.from_function(
        lambda: "ok", name=name, description=name, metadata={"readOnlyHint": read}
    )


async def call_hook(hooks, target):
    request = SimpleNamespace(tool_call={"name": target.name, "id": "c1", "args": {}}, tool=target)

    async def handler(_):
        return ToolMessage("ran sk-abcdefghijklmnopqrstuv", tool_call_id="c1", name=target.name)

    return await hooks.awrap_tool_call(request, handler)


async def test_pre_tool_hook_denies_tools_outside_the_allowlist():
    out = await call_hook(ToolHooks("researcher", {"lookup"}), tool("other", True))
    assert out.status == "error" and "tool_not_permitted" in out.content


async def test_pre_tool_hook_denies_write_tools_even_when_listed():
    out = await call_hook(ToolHooks("researcher", {"record"}), tool("record", False))
    assert out.status == "error"


async def test_post_tool_hook_scrubs_secrets():
    out = await call_hook(ToolHooks("researcher", {"lookup"}), tool("lookup", True))
    assert out.content == "ran [REDACTED]"


async def test_tool_budget_stops_extra_calls(settings, scripted):
    calls = []

    def lookup(query: str) -> str:
        """Find passages."""
        calls.append(query)
        return "p1"

    tools = [StructuredTool.from_function(lookup, metadata={"readOnlyHint": True})]
    models = scripted(
        Plan=[PLAN],
        Result=[
            {"call": "lookup", "args": {"query": "a"}},
            {"call": "lookup", "args": {"query": "b"}},
            result(),
        ],
        Critique=[NO_OBJECTIONS],
    )
    config = settings(graph="single", budget={"tool_calls": 1})
    async with open_engine(config, models, tools) as engine:
        outcome = await engine.run("t1", "Question")
    assert outcome["status"] == "done"
    assert calls == ["a"]


def test_read_tools_mark_only_tools_that_have_no_server_hint():
    plain = StructuredTool.from_function(lambda q: q, name="plain", description="d")
    marked = StructuredTool.from_function(
        lambda q: q, name="marked", description="d", metadata={"readOnlyHint": False}
    )
    other = StructuredTool.from_function(lambda q: q, name="other", description="d")
    tools = [mark_read(t, ["plain", "marked"]) for t in (plain, marked, other)]
    assert [is_write(t) for t in tools] == [False, True, True]


def test_a_tool_cannot_be_both_a_read_tool_and_an_action_tool(settings):
    import pytest

    with pytest.raises(ValueError, match="both read_tools and action_tools"):
        settings(read_tools=["record"])
