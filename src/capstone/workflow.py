"""The workflow interface. A workflow is one class whose `build` sets up its whole LangGraph
graph. It takes no constructor arguments. The workflows are in `capstone.workflows`:
`FixedPath` (C0), `SingleAgent` (C1), and `Supervisor` (C2).

Every workflow uses the same CVE agents, prompts, and skills
(`capstone.modules.cve_intelligence.agents`), so E1 compares only the graph shape. A test can
set other `AGENTS`, `PROMPTS`, or `SKILLS` in a subclass.

The JSON config names one workflow: `"workflow": "capstone.workflows:Supervisor"`."""

from importlib import import_module
from typing import TYPE_CHECKING, ClassVar

from capstone.modules.cve_intelligence import agents as cve
from capstone.modules.cve_intelligence.agents import Agent
from capstone.skills import Skill

if TYPE_CHECKING:
    from langchain_core.tools import BaseTool
    from langgraph.graph import StateGraph

__all__ = ["Agent", "Workflow", "load"]


class Workflow:
    AGENTS: ClassVar[dict[str, Agent]] = cve.AGENTS
    PROMPTS: ClassVar[dict[str, str]] = cve.PROMPTS
    SKILLS: ClassVar[dict[str, Skill]] = cve.SKILLS

    def __init__(self) -> None:
        if not self.AGENTS:
            raise ValueError(f"{type(self).__name__} has no AGENTS")
        self.agents = dict(self.AGENTS)
        self.prompts = dict(self.PROMPTS)
        self.skills = dict(self.SKILLS)

    def roster(self) -> str:
        return "\n".join(f"- {n}: {a.description}" for n, a in self.agents.items())

    def tools(self) -> list[str]:
        return [t for a in self.agents.values() for t in a.tools] + [
            t for s in self.skills.values() for t in s.tools
        ]

    def agent_prompts(self) -> dict[str, str]:
        """Agent name -> its prompt, for each agent of the graph. The prompt optimizer proposes
        changes to these; a person makes an approved change in code."""
        raise NotImplementedError

    def build(self, settings, models, tools: "list[BaseTool]") -> "StateGraph":
        """The whole LangGraph graph of this workflow."""
        raise NotImplementedError


def load(path: str) -> Workflow:
    """The workflow that `path` (`module:Class`) names."""
    module, _, name = path.partition(":")
    found = getattr(import_module(module), name, None) if name else None
    if not (isinstance(found, type) and issubclass(found, Workflow)):
        raise ValueError(f"{path} is not module:Class of a capstone.workflow.Workflow")
    if found.build is Workflow.build:
        raise ValueError(f"{path} has no graph: subclass FixedPath, SingleAgent, or Supervisor")
    return found()
