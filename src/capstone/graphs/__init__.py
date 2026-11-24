"""One file for each graph. The JSON setting `graph` chooses one:
- `fixed`: C0 (`c0`), one model call on the case text;
- `single`: C1 (`c1`), one agent with all the tools;
- `team` and `pipeline`: the two variants of C2 (`c2`).

The code nodes that all graphs share are in `capstone.graph`."""

from capstone.graphs import c0, c1, c2

GRAPHS = {"fixed": c0.build, "single": c1.build, "team": c2.supervisor, "pipeline": c2.pipeline}
