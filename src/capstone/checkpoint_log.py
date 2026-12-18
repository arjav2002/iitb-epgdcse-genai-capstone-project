"""Write each checkpoint to a JSONL file at the moment the checkpointer saves it.

Postgres keeps the checkpoints as msgpack blobs, which only LangGraph's saver can read.
`LoggedSaver` is the same Postgres saver. Each time it saves a checkpoint or the pending writes
of a task, it also appends one JSON line to `<dir>/<thread_id>.jsonl`. So the file grows while
the run goes, and it has the same data as Postgres, in a form that any program can read.

Each line has `kind`: `checkpoint` or `writes`.

- `checkpoint`: `thread_id`, `checkpoint_ns` (empty for the graph, `node:task` for an agent
  run), `checkpoint_id`, `parent_checkpoint_id`, `ts`, `metadata`, and `channel_values` (only
  the channels that changed in this checkpoint, as the saver stores them).
- `writes`: `thread_id`, `checkpoint_ns`, `checkpoint_id`, `task_id`, and `writes`
  (`[{"channel", "value"}]`), for example a tool result, a review request
  (`__interrupt__`), or an error (`__error__`).

Messages use LangChain's own serialization (`langchain_core.load.dumpd`), so
`langchain_core.load.load` turns them back into message objects. The values are scrubbed
of secrets, as the logs are.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import threading
from pathlib import Path
from typing import Any

from langchain_core.load import Serializable, dumpd
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.types import Send
from pydantic import BaseModel

from capstone.guardrails import scrub

_WRITE = threading.Lock()


def plain(value: Any) -> Any:
    """A JSON value: LangChain objects by `dumpd`, other models and tuples as their fields."""
    if isinstance(value, Serializable):
        return dumpd(value)
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if hasattr(value, "_asdict"):
        return plain(value._asdict())
    if isinstance(value, Send):
        return {"send": value.node, "arg": plain(value.arg)}
    if isinstance(value, list | tuple | set):
        return [plain(v) for v in value]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return plain(dataclasses.asdict(value))
    if isinstance(value, str):
        return scrub(value)
    if value is None or isinstance(value, bool | int | float):
        return value
    return scrub(str(value))


class LoggedSaver(AsyncPostgresSaver):
    log_dir: Path | None = None

    def _append(self, config: dict, row: dict) -> None:
        if self.log_dir is None:
            return
        configurable = config["configurable"]
        thread_id = str(configurable["thread_id"])
        row = {
            "kind": row.pop("kind"),
            "thread_id": thread_id,
            "checkpoint_ns": configurable.get("checkpoint_ns", ""),
            **row,
        }
        line = json.dumps(plain(row), ensure_ascii=False) + "\n"
        name = "".join(c if c.isalnum() or c in "-_" else "_" for c in thread_id)
        with _WRITE:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            with (self.log_dir / f"{name}.jsonl").open("a", encoding="utf-8") as file:
                file.write(line)

    async def _log(self, config: dict, row: dict) -> None:
        # In a thread: the LangGraph server does not let a node block its event loop with file I/O.
        if self.log_dir is not None:
            await asyncio.to_thread(self._append, config, row)

    async def aput(self, config, checkpoint, metadata, new_versions):
        saved = await super().aput(config, checkpoint, metadata, new_versions)
        values = checkpoint.get("channel_values", {})
        await self._log(
            config,
            {
                "kind": "checkpoint",
                "checkpoint_id": checkpoint["id"],
                "parent_checkpoint_id": config["configurable"].get("checkpoint_id"),
                "ts": checkpoint["ts"],
                "metadata": metadata,
                "channel_values": {k: values[k] for k in new_versions if k in values},
            },
        )
        return saved

    async def aput_writes(self, config, writes, task_id, task_path=""):
        await super().aput_writes(config, writes, task_id, task_path)
        await self._log(
            config,
            {
                "kind": "writes",
                "checkpoint_id": config["configurable"].get("checkpoint_id"),
                "task_id": task_id,
                "writes": [{"channel": c, "value": v} for c, v in writes],
            },
        )
