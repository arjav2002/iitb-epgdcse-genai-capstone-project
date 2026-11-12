"""MCP tools and the hooks around every tool call.

Before a call, the hook checks the agent's permission. Write tools are never given to an
agent; only the action step calls them, after approval. After a call, the hook removes
secrets, and logs the call. Call budgets use the built-in limit middleware."""

import json
import time

from langchain.agents.middleware import (
    AgentMiddleware,
    ClearToolUsesEdit,
    ContextEditingMiddleware,
    ModelCallLimitMiddleware,
    ToolCallLimitMiddleware,
)
from langchain_core.messages import ToolMessage
from langchain_core.tools import BaseTool
from langchain_mcp_adapters.client import MultiServerMCPClient

from capstone import guardrails
from capstone.logs import get_logger
from capstone.settings import Settings

log = get_logger("capstone.tools")


def is_write(tool: BaseTool) -> bool:
    """A tool is read-only only if its server marks it with `readOnlyHint`."""
    return not (tool.metadata or {}).get("readOnlyHint", False)


async def load_tools(settings: Settings) -> list[BaseTool]:
    if not settings.servers:
        return []
    return await MultiServerMCPClient(settings.servers).get_tools()


class ToolHooks(AgentMiddleware):
    def __init__(self, agent: str, allowed: set[str]):
        super().__init__()
        self.agent, self.allowed = agent, allowed

    async def awrap_tool_call(self, request, handler):
        call, tool = request.tool_call, request.tool
        if tool is not None and (call["name"] not in self.allowed or is_write(tool)):
            log.warning("tool_denied", agent=self.agent, tool=call["name"])
            return ToolMessage(
                json.dumps({"data": None, "error": "tool_not_permitted_for_agent"}),
                tool_call_id=call["id"],
                name=call["name"],
                status="error",
            )
        started = time.monotonic()
        result = await handler(request)
        if isinstance(result, ToolMessage) and isinstance(result.content, str):
            result.content = guardrails.scrub(result.content)
        log.info(
            "tool_call",
            agent=self.agent,
            tool=call["name"],
            status=getattr(result, "status", "success"),
            seconds=round(time.monotonic() - started, 3),
            args=call["args"],
        )
        return result


class Usage(AgentMiddleware):
    """Logs the tokens of each model call."""

    def __init__(self, agent: str):
        super().__init__()
        self.agent = agent

    async def aafter_model(self, state, runtime):
        message = state["messages"][-1]
        usage = getattr(message, "usage_metadata", None) or {}
        log.info(
            "model_call",
            agent=self.agent,
            model=(getattr(message, "response_metadata", None) or {}).get("model_name"),
            input_tokens=usage.get("input_tokens", 0),
            output_tokens=usage.get("output_tokens", 0),
        )
        return None


def agent_tools(tools: list[BaseTool], names: list[str]) -> list[BaseTool]:
    """The read tools that an agent may call. Write tools are always left out."""
    return [t for t in tools if t.name in names and not is_write(t)]


def middleware(settings: Settings, agent: str, tools: list[BaseTool]) -> list[AgentMiddleware]:
    budget = settings.budget
    return [
        Usage(agent),
        ToolHooks(agent, {t.name for t in tools}),
        ModelCallLimitMiddleware(run_limit=budget.model_calls, exit_behavior="end"),
        *[ToolCallLimitMiddleware(tool_name=t.name, run_limit=budget.tool_calls) for t in tools],
        ContextEditingMiddleware(
            edits=[ClearToolUsesEdit(trigger=settings.memory.trim_tool_tokens)]
        ),
    ]
