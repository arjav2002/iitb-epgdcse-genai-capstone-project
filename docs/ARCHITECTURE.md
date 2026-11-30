# Architecture

The engine triages one CVE request with a team of agents. It checks the answer, and it asks a
person before any write.


## System diagram

```mermaid
flowchart LR
    user([Analyst]) -->|CLI or HTTP + bearer token| entry
    reviewer([Reviewer]) -->|approve / edit / reject| entry

    subgraph entry [Entry points]
        cli[capstone CLI]
        server[LangGraph server<br/>+ capstone.api routes]
    end

    entry --> graph

    subgraph graph [LangGraph graph: src/capstone/graph.py + workflows/]
        gi[guard_input] --> rem[remember] --> plan --> work
        work --> crit[critique] --> pol[policy] --> go[guard_output] --> rev[review] --> act --> ep[episode]
    end

    work -->|read tools| mcp
    act -->|approved write only| mcp

    subgraph mcp [MCP servers: MCP/]
        cve[cve :8001]
        inv[inventory :8002]
        web[websearch :8003]
        rag[rag :8004]
    end

    mcp --> cvedb[(cve_datastore<br/>Postgres, read-only user)]
    graph <--> pg[(Postgres<br/>checkpoints + LangMem store)]
    graph --> models[OpenRouter or local models<br/>capstone.inference]
    graph --> logs[JSON logs + runs/*.jsonl]
    logs --> metrics["GET /capstone/metrics for Prometheus"]
```

The graph of the default config (C2) is below. To print it, run
`uv run capstone --config configs/cve.json graph`.

```mermaid
graph TD;
    __start__ -.-> guard_input;
    __start__ -.-> reflect;
    guard_input -.-> remember;
    guard_input -.-> __end__;
    remember --> plan;
    plan --> work;
    work -.-> plan;
    work -.-> critique;
    work -.-> policy;
    critique -.-> work;
    critique -.-> policy;
    policy -.-> guard_output;
    policy -.-> episode;
    guard_output -.-> review;
    guard_output -.-> episode;
    guard_output -.-> __end__;
    review -.-> act;
    review -.-> policy;
    review -.-> episode;
    review -.-> review;
    act --> episode;
    episode --> __end__;
    reflect -.-> memory_review;
    reflect -.-> __end__;
    memory_review -.-> memory_review;
    memory_review -.-> __end__;
```

A dotted line is a conditional edge. A solid line always runs.


## Walkthrough of one request

The example request is "Assess CVE-2021-44228 on our assets and propose a remediation draft".
It runs on C2 (`capstone.workflows:Supervisor`).

1. **Entry.** The analyst sends the request with `capstone run` or to the LangGraph server. The
   server checks the bearer token (`capstone.auth`). A new thread starts.
2. **`guard_input`.** The node removes secrets and masks emails and card numbers. Then it checks
   for injection-like text, the length, the scope (one model call), and the safety classifier
   (`models.guard`). If one check fails, the run ends with the status `blocked`.
3. **`remember`.** The node copies the newest approved general facts into the session memory of
   this thread.
4. **`plan`.** The planner writes a typed `Plan`. Each step names one specialist, for example
   `threat_intel` for KEV and EPSS, and `infra_sre` for the exposure of the assets.
5. **`work`.** The supervisor gives each step to its specialist. Each specialist calls only its
   own read tools on the MCP servers, with a budget for each tool. Each one returns a typed report
   with citations. The supervisor combines the reports into one answer, with a proposed
   `create_assessment_draft` action. If a tool result contradicts the plan, the graph goes back to
   `plan` (at most `budget.replans` times).
6. **`critique`.** The critic checks the answer. If it has objections, the graph goes back to
   `work` (at most `budget.revision_rounds` times).
7. **`policy`.** Code checks each citation against the passages that the tools returned in this
   run. The governance rules check the proposed decision (`check_policy`). A violation blocks the
   run.
8. **`guard_output`.** The node removes secrets from the answer and the action. The safety
   classifier checks the answer.
9. **`review`.** The run stops with `interrupt()`. The reviewer sees the exact action, its
   `payload_sha256`, the policy notes, and the objections that the critic still has. The reviewer
   approves, edits, or rejects. An edit needs a new approval.
10. **`act`.** The node checks that the approval matches the hash of the action. Then it calls the
    write tool once, and puts the name of the reviewer in `approved_by`.
11. **`episode`.** LangMem updates the session facts from the run. Then the node saves the run as
    one episode in the session memory. The agents have no memory tools.
12. **Close (later).** `capstone close <thread>` runs `reflect`. This node proposes changes to the
    general memory. `memory_review` asks a person to approve each change.

Each step writes JSON log events. The checkpointer writes each checkpoint to Postgres and to
`runs/<thread>.jsonl`.


## Graph shapes for E1

| Shape | Workflow | Difference from C2 |
|---|---|---|
| C0 | `FixedPath` | No `remember`, `plan`, `work`, or `critique`. An `answer` node calls the case tools in code, then one model call answers. |
| C1 | `SingleAgent` | No `plan` or `critique`. One agent has all the read tools, in skill groups. |
| C2 | `Supervisor` | The full graph above. |

All three use the same tools, prompts, guardrails, and policy, review, and act nodes.
