"""One logger interface for the whole engine.

Callers write structured events: `log.info("tool_call", tool="lookup", seconds=0.2)`.
Every value is scrubbed of secrets before it leaves the process. The default sink writes one
JSON line per event through stdlib `logging`. To send events somewhere else, give
`set_sink()` a function `(level, logger_name, event, fields) -> None`. `listen()` adds a
function that also gets each event; `capstone.metrics` uses it."""

import json
import logging
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol

from capstone.guardrails import scrub

Sink = Callable[[int, str, str, dict[str, Any]], None]


class Logger(Protocol):
    def debug(self, event: str, **fields: Any) -> None: ...
    def info(self, event: str, **fields: Any) -> None: ...
    def warning(self, event: str, **fields: Any) -> None: ...
    def error(self, event: str, **fields: Any) -> None: ...


def clean(value: Any) -> Any:
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, dict):
        return {str(k): clean(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set):
        return [clean(v) for v in value]
    if value is None or isinstance(value, bool | int | float):
        return value
    return scrub(str(value))


def stdlib_sink(level: int, name: str, event: str, fields: dict[str, Any]) -> None:
    logger = logging.getLogger(name)
    if logger.isEnabledFor(level):
        record = {
            "at": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "level": logging.getLevelName(level).lower(),
            "logger": name,
            "event": event,
            **fields,
        }
        logger.log(level, json.dumps(record, default=str, ensure_ascii=False))


_sink: Sink = stdlib_sink
_listeners: list[Callable[[str, dict[str, Any]], None]] = []


def set_sink(sink: Sink) -> None:
    global _sink
    _sink = sink


def listen(listener: Callable[[str, dict[str, Any]], None]) -> None:
    """Also give each event to `listener(event, fields)`, for example to count it as a metric."""
    if listener not in _listeners:
        _listeners.append(listener)


class EventLogger:
    def __init__(self, name: str):
        self.name = name

    def _emit(self, level: int, event: str, fields: dict[str, Any]) -> None:
        try:
            fields = clean(fields)
            _sink(level, self.name, event, fields)
            for listener in _listeners:
                listener(event, fields)
        except Exception:  # noqa: BLE001 - a log failure must never stop a run
            logging.getLogger(__name__).exception("log sink failed")

    def debug(self, event: str, **fields: Any) -> None:
        self._emit(logging.DEBUG, event, fields)

    def info(self, event: str, **fields: Any) -> None:
        self._emit(logging.INFO, event, fields)

    def warning(self, event: str, **fields: Any) -> None:
        self._emit(logging.WARNING, event, fields)

    def error(self, event: str, **fields: Any) -> None:
        self._emit(logging.ERROR, event, fields)


def get_logger(name: str) -> Logger:
    return EventLogger(name)


def configure(level: str = "INFO") -> None:
    """Send capstone events to stderr as JSON lines. Call once at process start."""
    root = logging.getLogger("capstone")
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(message)s"))
        root.addHandler(handler)
        root.propagate = False
    root.setLevel(level.upper())
