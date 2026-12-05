# Memory policy

This page says what the engine saves, when it saves it, who can read it, and how a person can
correct or delete it. The code is in [`src/capstone/memory.py`](../src/capstone/memory.py) and
[`src/capstone/graph.py`](../src/capstone/graph.py).


## What is saved

| Memory | What it holds | Where |
|---|---|---|
| Short-term | The `messages` of one thread: requests, tool calls and replies, and reviewed actions. | The checkpointer, in Postgres and `runs/<thread>.jsonl` |
| Session facts | Facts as `Triple`s (subject, predicate, object, context). | `("session", thread_id, "semantic")` |
| Session episodes | One `Episode` for each run: observation, thoughts, action, and result. | `("session", thread_id, "episodic")` |
| General facts and episodes | Facts and episodes that a person approved. | `("general", kind)` |
| Archive | The old version of each changed, removed, or capped general item. | `("archive", kind)` |
| Playbook | A frozen copy of the general items, for a fixed eval run. | `("playbook", name, kind)` |

The engine saves no user profile and no personal data. `guard_input` removes secrets and masks
personal data before any memory step. Each episode also gets the secret scrub.

Prompts are not memory. They are code. A proposed prompt change goes to `proposed_prompts`, and
a person reviews it as a code change (`capstone prompts diff <thread>`).


## When it is saved

- **Short-term:** at each checkpoint of a run.
- **Session facts:** after each run, when LangMem's store manager adds the facts that later
  turns need and corrects the facts that the run contradicts (`features.session_upkeep`). The
  agents have no memory tools.
- **Session episodes:** at the end of each run that no guardrail blocked (`episode` node).
- **General items:** only when a session closes (`capstone close <thread>`) and a person approves,
  edits, or rejects each proposed change (`memory_review`).
- **Archive:** before a general item changes or is removed, and when the cap of
  `memory.max_episodes` (200) removes the oldest episode.
- **Never during eval.** `capstone eval` never closes a session, and it turns reflexion off. So
  held-out cases never become memory.


## Who can read it

| Memory | Readers |
|---|---|
| Short-term and session items | Only the agents of that thread. |
| General items | Every agent of every session: at most `memory.seed_facts` facts are copied into a new session, and at most `memory.examples` matching episodes are shown as examples. An item with instruction-like text is not put in a prompt. |
| Archive | No agent and no tool. A person can list it: `capstone memory list --archived`, or `GET /memory/{kind}?archived=true` with the bearer token. |
| All HTTP routes | Only callers with `CAPSTONE_API_TOKEN` or `CAPSTONE_REVIEWER_TOKEN`. |


## How to correct or delete it

- **A session:** LangMem corrects or removes a session fact after a run that contradicts it.
  `capstone forget
  <thread>` (or `POST /threads/{id}/forget`) deletes the checkpoints and the session memory of
  the thread.
- **A general item:** close a session that changes it. Then approve the `update` or `delete`
  request with `capstone memory review --thread <id>`. The old version goes to the archive.
- **A lesson that harms results:** reject it at review. Keep one rejected lesson with its reason
  for the E3 report.
- **The memory of an experiment:** set `memory.playbook` to a frozen playbook. The run then uses
  only that copy.
- **To turn memory off:** set `session_memory`, `session_upkeep`, `episodic_memory`, or
  `procedural_memory` to `false` in `features` (see `configs/experiments/memory-off.json`).

`forget` does not delete general items, because they are general knowledge, not about one case.
There is no command yet that deletes archive items.
