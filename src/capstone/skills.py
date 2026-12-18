"""Skills: groups of read tools that an agent loads when it needs them (progressive disclosure).

The agent sees only the skill names and descriptions and a `load_skill` tool. When it loads a
skill, the skill's name goes into the agent state, and from the next model call the model also
gets the tool schemas of that skill. This is the LangChain skills pattern with dynamic tools:
a tool that updates the state, and middleware that chooses `request.tools` from the state.

A tool that is in no skill is always visible. A tool of a skill that is not loaded is refused."""

import operator
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, NotRequired

from langchain.agents.middleware import AgentMiddleware, AgentState
from langchain.tools import ToolRuntime, tool
from langchain_core.messages import ToolMessage
from langgraph.types import Command

from capstone.tools import refusal

LOAD = "load_skill"


@dataclass(frozen=True)
class Skill:
    description: str
    tools: tuple[str, ...]
    instructions: str = ""
    """Text that the agent gets when it loads the skill."""


class SkillState(AgentState):
    skills: NotRequired[Annotated[list[str], operator.add]]
    """The skills loaded in this agent run. Parallel loads add up."""


def catalogue(skills: Mapping[str, Skill]) -> str:
    lines = "\n".join(f"- {name}: {s.description}" for name, s in skills.items())
    return (
        "\n\n## Skills\nYour tools are in skills. Call load_skill for a skill before you call "
        "its tools. Do not load all skills at once. Load only the skills that are directly "
        "relevant to the current step.\n" + lines
    )


def loader(skills: Mapping[str, Skill]):
    @tool(LOAD)
    def load_skill(name: str, runtime: ToolRuntime) -> Command:
        """Load a skill: you can call its tools from your next step."""
        skill = skills.get(name)
        if skill is None:
            text = f"Unknown skill {name!r}. Skills: {', '.join(skills)}."
            message = ToolMessage(text, tool_call_id=runtime.tool_call_id, name=LOAD)
            return Command(update={"messages": [message]})
        text = f"Loaded {name}. Tools: {', '.join(skill.tools)}." + (
            f"\n{skill.instructions}" if skill.instructions else ""
        )
        message = ToolMessage(text, tool_call_id=runtime.tool_call_id, name=LOAD)
        return Command(update={"messages": [message], "skills": [name]})

    load_skill.metadata = {"readOnlyHint": True}
    return load_skill


class Skills(AgentMiddleware):
    """Gives the model only the tools of the loaded skills, and `load_skill`."""

    state_schema = SkillState

    def __init__(self, skills: Mapping[str, Skill]):
        super().__init__()
        self.skills = skills
        self.gated = {t for s in skills.values() for t in s.tools}

    def allowed(self, state) -> set[str]:
        loaded = (state or {}).get("skills", [])
        return {t for name in loaded if name in self.skills for t in self.skills[name].tools}

    async def awrap_model_call(self, request, handler):
        allowed = self.allowed(request.state)
        tools = [t for t in request.tools if t.name not in self.gated or t.name in allowed]
        return await handler(request.override(tools=tools))

    async def awrap_tool_call(self, request, handler):
        call = request.tool_call
        if call["name"] in self.gated and call["name"] not in self.allowed(request.state):
            owner = next(n for n, s in self.skills.items() if call["name"] in s.tools)
            return refusal(call, f"skill_not_loaded: call load_skill({owner!r}) first.")
        return await handler(request)
