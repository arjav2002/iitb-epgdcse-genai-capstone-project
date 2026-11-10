"""Shared execution of configured graphs; domain handlers supply node behavior."""

from collections.abc import Callable, Mapping

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, StateGraph
from langgraph.store.base import BaseStore

from capstone.core.config import GraphConfig


class GraphEngine:
    def __init__(
        self,
        config: GraphConfig,
        state_schema: type,
        handlers: Mapping[str, Callable],
        *,
        checkpointer: BaseCheckpointSaver | None = None,
        store: BaseStore | None = None,
        routers: Mapping[str, Callable] | None = None,
    ):
        names = {node.name for node in config.nodes}
        if set(handlers) != names:
            raise ValueError("Graph handlers must match the configured nodes.")
        routers = routers or {}
        conditional = {node.name for node in config.nodes if node.routes}
        if not set(routers) <= conditional:
            raise ValueError("Graph routers require configured conditional nodes.")
        graph = StateGraph(state_schema)
        for node in config.nodes:
            graph.add_node(node.name, handlers[node.name])
        graph.set_entry_point(config.start)
        for node in config.nodes:
            if node.next:
                graph.add_edge(node.name, END if node.next == "__end__" else node.next)
            else:
                graph.add_conditional_edges(
                    node.name,
                    routers.get(node.name, self._state_route),
                    {
                        route: END if target == "__end__" else target
                        for route, target in node.routes.items()
                    },
                )
        self.graph = graph.compile(checkpointer=checkpointer, store=store)

    @staticmethod
    def _state_route(state):
        return state.get("route", "continue")

    async def invoke(self, value, config):
        return await self.graph.ainvoke(value, config)
