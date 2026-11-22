import json

from langchain_core.messages import AIMessage, ToolMessage

from capstone import citations
from capstone.settings import Evidence


def test_passages_are_found_in_any_tool_result_shape():
    rag = json.dumps({"data": [{"passage_id": "nvd:CVE-1:0", "content": "A heap overflow."}]})
    mcp_blocks = [{"type": "text", "text": json.dumps({"data": {"id": 7, "text": "Patch 2.1."}})}]
    found = citations.passages([rag, mcp_blocks, "plain text", {"id": "x"}])
    assert found == {"nvd:CVE-1:0": "A heap overflow.", "7": "Patch 2.1."}


def test_messages_give_passages_from_content_and_artifact():
    messages = [
        AIMessage(content="", tool_calls=[{"name": "t", "args": {}, "id": "1"}]),
        ToolMessage('{"id": "p1", "text": "One"}', tool_call_id="1"),
        ToolMessage("report", tool_call_id="2", artifact={citations.ARTIFACT: {"p2": "Two"}}),
    ]
    assert citations.from_messages(messages) == {"p1": "One", "p2": "Two"}


def test_check_needs_a_known_passage_and_an_exact_quote():
    evidence = {"p1": "The fix is in version 2.1."}
    assert citations.check([{"passage_id": "p1", "quote": "version 2.1"}], evidence) == []
    assert citations.check(
        [
            {"passage_id": "p1", "quote": "version 3"},
            {"passage_id": "p2", "quote": "anything"},
            {"passage_id": "p1", "quote": ""},
        ],
        evidence,
    ) == [
        "citation_quote_not_in_passage:p1",
        "citation_unknown_passage:p2",
        "citation_quote_not_in_passage:p1",
    ]


def test_passage_keys_come_from_the_settings():
    keys = Evidence(id_keys=["ref"], text_keys=["body"])
    value = {"ref": "r1", "body": "Text.", "id": "x", "text": "Other."}
    assert citations.passages(value, keys) == {"r1": "Text."}
    assert citations.passages(value) == {"x": "Other."}
