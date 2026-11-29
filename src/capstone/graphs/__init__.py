"""One file for each graph. Each file declares its whole graph. The JSON setting `graph`
chooses one:
- `fixed`: C0 (`c0`), one model call on the case data;
- `single`: C1 (`c1`), one agent with all the tools;
- `supervisor`: C2 (`c2`), a supervisor with the specialists as tools.

The nodes that the graphs share are in `capstone.graph`."""

from capstone.graphs import c0, c1, c2

GRAPHS = {"fixed": c0.build, "single": c1.build, "supervisor": c2.build}
