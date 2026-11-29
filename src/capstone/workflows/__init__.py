"""The workflows. Each workflow is one class whose `build` sets up its whole LangGraph graph
(`capstone.workflow.Workflow`). The graph shapes, one file each:

- `FixedPath` (C0, `fixed_path`): one model call on the case data;
- `SingleAgent` (C1, `single_agent`): one agent with all the tools;
- `Supervisor` (C2, `supervisor`): a supervisor with the specialists as tools.

The nodes that every workflow uses are in `capstone.graph`. `research` has the
use-case-neutral workflows; `capstone.modules.cve_intelligence.workflow` has the CVE ones."""

from capstone.workflows.fixed_path import FixedPath
from capstone.workflows.single_agent import SingleAgent
from capstone.workflows.supervisor import Supervisor

__all__ = ["FixedPath", "SingleAgent", "Supervisor"]
