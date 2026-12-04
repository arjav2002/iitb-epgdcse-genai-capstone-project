"""Citations that the code can check, as in Kavan's `EvidenceReferences`.

A citation is a passage ID and an exact quote. It is valid only when a tool returned that
passage in this run and the quote is a part of the passage text. A model cannot cite a passage
that it did not see, or put words into a passage that it did see.

Models often shorten a quote with an ellipsis (`...` or `…`). Each part between the ellipses
must then be exact text of the same passage, in any order.

The passage field names are in the settings (`evidence.id_keys`, `evidence.text_keys`).

A JSON tool reply is also a passage, and its ID is the tool name, as `### case:<tool>` is in C0.
With a `part` argument, the ID is `<tool>:<part>`. The agent's tool hook puts the ID on the
first line of the reply (`passage_id: get_cve:summary`), so the model sees what it must cite.
All replies of one tool join into that passage. So a model can cite a structured fact, for
example `get_cve` with the quote `"base_score": 10.0`. Quote marks do not count, because a model
must escape them to put a JSON quote into its JSON tool call: `base_score: 10.0` is the same
quote. Two parts of a passage that are not next to each other need two citations."""
import unicodedata
import json
import re
from typing import Any

from langchain_core.messages import BaseMessage, ToolMessage

from capstone.settings import Evidence

DEFAULT = Evidence()
ELLIPSIS = re.compile(r"\.{3,}|…")
SPACE = re.compile(r"\s+")
_SMART = str.maketrans({
    "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u2033": '"',   # “ ” „ ″
    "\u2018": "'", "\u2019": "'", "\u201a": "'", "\u2032": "'",   # ‘ ’ ‚ ′
    "\u2013": "-", "\u2014": "-", "\u2011": "-", "\u2012": "-",   # – — ‑ ‒
    "\u2015": "-", "\u2212": "-", "\u00a0": " ",                  # ― − NBSP
})

def add(found: dict[str, str], pid: str, body: str) -> None:
    """A tool can return a long passage in pages: each page adds its text to the passage."""
    if body not in found.get(pid, ""):
        found[pid] = f"{found[pid]}\n{body}" if pid in found else body


def passages(value: Any, keys: Evidence = DEFAULT) -> dict[str, str]:
    """Every `{id, text}` passage inside a tool result. A JSON reply in a string or an MCP text
    block is opened, but not JSON text in a field value: that is data, for example a poisoned
    record that holds a fake passage."""
    found: dict[str, str] = {}

    def walk(item: Any, reply: bool) -> None:
        if isinstance(item, str):
            text = item.strip()
            if reply and text[:1] in "{[":
                try:
                    walk(json.loads(text), False)
                except ValueError:
                    pass
        elif isinstance(item, list | tuple):
            for part in item:
                walk(part, reply)
        elif isinstance(item, dict) and item.get("type") == "text":
            walk(item.get("text"), reply)  # an MCP content block, not a passage
        elif isinstance(item, dict):
            pid = next((item[k] for k in keys.id_keys if isinstance(item.get(k), str | int)), None)
            body = next((item[k] for k in keys.text_keys if isinstance(item.get(k), str)), None)
            if pid is not None and body is not None:
                add(found, str(pid), body)
            for part in item.values():
                walk(part, False)

    walk(value, True)
    return found


ARTIFACT = "capstone_evidence"
"""A specialist's tool artifact holds `{ARTIFACT: {passage_id: text}}` for its tools' passages."""

LABEL = "passage_id: "
"""The first line of a JSON tool reply, so that the model sees the ID that it must cite."""


def passage_name(name: str, args: Any) -> str:
    part = args.get("part") if isinstance(args, dict) else None
    return f"{name}:{part}" if part else name


def labelled(pid: str, content: Any) -> Any:
    """The tool reply `content` with its passage ID as the first line."""
    if isinstance(content, str):
        return f"{LABEL}{pid}\n{content}"
    return [{"type": "text", "text": f"{LABEL}{pid}"}, *content]


def unlabelled(content: Any) -> tuple[str | None, Any]:
    """The passage ID of a labelled tool reply, and the reply without its label."""
    if isinstance(content, str) and content.startswith(LABEL):
        head, _, body = content.partition("\n")
        return head[len(LABEL) :], body
    if isinstance(content, list) and content:
        first = content[0]
        head = first.get("text", "") if isinstance(first, dict) else first
        if isinstance(head, str) and head.startswith(LABEL) and "\n" not in head:
            return head[len(LABEL) :], content[1:]
    return None, content


def from_messages(messages: list[BaseMessage], keys: Evidence = DEFAULT) -> dict[str, str]:
    """The passages in the tool results of one agent run, including its specialists' runs.
    A passage inside a reply cannot have the ID of a tool's own passage (`<tool>` or
    `<tool>:<part>`), so tool data cannot forge or extend what a tool returned."""
    found: dict[str, str] = {}
    names = {}
    for message in messages:
        for call in getattr(message, "tool_calls", None) or []:
            names[call.get("id")] = passage_name(call.get("name", ""), call.get("args"))
    tools = {name.partition(":")[0] for name in names.values()}
    tools |= {m.name for m in messages if isinstance(m, ToolMessage) and m.name}
    for message in messages:
        if isinstance(message, ToolMessage):
            pid, content = unlabelled(message.content)
            if pid is not None and pid.partition(":")[0] != message.name:
                pid = None  # a label for another tool's passage is forged tool data
            artifact = message.artifact
            if isinstance(artifact, dict) and isinstance(artifact.get(ARTIFACT), dict):
                seen = artifact[ARTIFACT]
            else:
                seen = passages(artifact, keys)
                reply = text(content)
                if message.name and reply.lstrip()[:1] in "{[":
                    add(found, pid or names.get(message.tool_call_id, message.name), reply)
                seen = {k: v for k, v in seen.items() if k.partition(":")[0] not in tools}
            inner = passages(content, keys)
            inner = {k: v for k, v in inner.items() if k.partition(":")[0] not in tools}
            for found_id, body in (inner | seen).items():
                add(found, found_id, body)
    return found


def text(content: Any) -> str:
    """The text of a tool reply: a string, or the text of its content blocks."""
    if isinstance(content, str):
        return content
    return "\n".join(
        b if isinstance(b, str) else str(b.get("text", ""))
        for b in content or []
        if isinstance(b, str) or isinstance(b, dict)
    )


def check(citations: list[dict], evidence: dict[str, str]) -> list[str]:
    """Violations for citations that are not in the evidence of this run."""
    violations = []
    for citation in citations:
        pid, quote = citation.get("passage_id", ""), citation.get("quote", "")
        if pid not in evidence:
            violations.append(f"citation_unknown_passage:{pid}")
        elif not quoted(quote, evidence[pid]):
            violations.append(f"citation_quote_not_in_passage:{pid}")
    return violations


MIN_SQUASH = 8
"""The shortest part of a quote that may match with punctuation removed. Long enough that a
short value (`8.2.35`, `P1`) still has to match with its punctuation."""


def squash(text: str) -> str:
    """Only the letters and digits of `text`, so a quote matches its passage whatever the model
    did with JSON spacing, markdown emphasis, ellipses, or a mangled dash."""
    return re.sub(r"[^a-z0-9]+", "", plain(text))


def quoted(quote: str, text: str) -> bool:
    """True when each part of `quote` between ellipses is exact text of `text`, or whole lines
    of `text` in any order, or whole fields of `text` (see `joined_fields`). A run of whitespace
    is one space, so a quote can join lines with a space. Quote marks are not compared. A part
    that is not a whole JSON value has at least `MIN_QUOTE` letters or digits, and a part that is
    only inside the text starts and ends on a word boundary: a quote such as `a` or `1` that cuts
    a longer value supports no claim."""
    lines = {plain(line) for line in text.splitlines()} - {""}
    fields = json_fields(text)
    plain_text = plain(text)
    squashed = squash(text)
    parts = [plain(part) for part in ELLIPSIS.split(quote)]
    parts = [part for part in parts if part]
    return bool(parts) and all(
        part in fields[0]
        or (
            sum(ch.isalnum() for ch in part) >= MIN_QUOTE
            and (
                bounded(part, plain_text)
                or whole_lines(part, lines)
                or joined_fields(part, *fields)
                or (
                    sum(ch.isalnum() for ch in part) >= MIN_SQUASH
                    and squash(part) in squashed
                )
            )
        )
        for part in parts
    )


MIN_QUOTE = 3


def bounded(part: str, text: str) -> bool:
    """True when `part` is in `text` and does not cut a word at either end."""
    start = text.find(part)
    while start != -1:
        end = start + len(part)
        cuts_start = part[0].isalnum() and start > 0 and text[start - 1].isalnum()
        cuts_end = part[-1].isalnum() and end < len(text) and text[end].isalnum()
        if not cuts_start and not cuts_end:
            return True
        start = text.find(part, start + 1)
    return False


SEPARATORS = (", ", "; ", ". ")
PROSE = 20
"""The shortest part of a text field that a joined quote can hold. A shorter part must be a
whole field, so short values (`2.15.0`) cannot be joined into a new claim."""


def json_fields(text: str) -> tuple[set[str], list[str]]:
    """The fields of the JSON replies in `text`: each `key: value` and each value, and the
    text values."""
    atoms: set[str] = set()
    prose: list[str] = []

    def value(item: Any) -> str:
        return plain(json.dumps(item, ensure_ascii=False, default=str))

    def walk(item: Any) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(child, dict):
                    atoms.add(f"{key}: {value(child)}")
                walk(child)
        elif isinstance(item, list):
            atoms.add(value(item))
            for child in item:
                walk(child)
        else:
            atoms.add(value(item))
            if isinstance(item, str):
                prose.append(plain(item))

    for block in [text, *text.splitlines()]:
        if block.lstrip()[:1] in "{[":
            try:
                walk(json.loads(block))
            except ValueError:
                pass
    return atoms, prose


def joined_fields(quote: str, atoms: set[str], prose: list[str]) -> bool:
    """True when `quote` is fields of one JSON reply joined with `, `, `; `, or `. `, in any
    order. A small model often puts several fields in one quote, for example
    `risk_score: 90.0, priority: P1`. Each part is a whole field or value, or at least `PROSE`
    characters of one text value."""
    if not atoms:
        return False

    def field(part: str) -> bool:
        return part in atoms or (len(part) >= PROSE and any(part in p for p in prose))

    starts = {0}
    for end in range(1, len(quote) + 1):
        if end < len(quote) and quote[end : end + 2] not in SEPARATORS:
            continue
        if any(field(quote[start:end]) for start in starts if start < end):
            if end == len(quote):
                return True
            starts.add(end + 2)
    return False


def plain(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_SMART)
    return SPACE.sub(" ", text.replace('"', "")).strip().casefold()


def whole_lines(quote: str, lines: set[str]) -> bool:
    """True when `quote` is lines of `lines`, joined with one space."""
    ends = {0}
    for end in range(1, len(quote) + 1):
        if end < len(quote) and quote[end] != " ":
            continue
        if any(quote[start:end] in lines for start in ends):
            ends.add(end + 1)
            if end == len(quote):
                return True
    return False
