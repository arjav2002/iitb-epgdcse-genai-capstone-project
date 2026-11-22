"""The inference module: every model call logs one `model_usage` event. No real HTTP calls."""

import json

import httpx
import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, LLMResult

from capstone import inference, logs


@pytest.fixture
def events():
    seen = []
    logs.set_sink(lambda level, name, event, fields: seen.append((event, fields)))
    yield seen
    logs.set_sink(logs.stdlib_sink)


@pytest.fixture
def openrouter(monkeypatch):
    """Replace `httpx.post` with a fake OpenRouter that answers embeddings and rerank."""
    requests = []

    def fake_post(url, json=None, headers=None, timeout=None):
        requests.append((url, json, headers))
        if url.endswith("/embeddings"):
            body = {
                "data": [
                    {"index": i, "embedding": [float(i), 1.0]}
                    for i in reversed(range(len(json["input"])))
                ],
                "usage": {"prompt_tokens": 7 * len(json["input"]), "cost": 0.001},
            }
        else:
            body = {
                "results": [
                    {"index": 1, "relevance_score": 0.9},
                    {"index": 0, "relevance_score": 0.2},
                ],
                "usage": {"search_units": 1, "cost": 0.002},
            }
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))

    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    monkeypatch.setattr(inference.httpx, "post", fake_post)
    return requests


def test_embed_keeps_order_batches_and_logs_usage(openrouter, events):
    vectors = inference.embed(["a", "b", "c"], "some/embed", caller="rag", batch=2)
    assert vectors == [[0.0, 1.0], [1.0, 1.0], [0.0, 1.0]]
    assert len(openrouter) == 2
    url, body, headers = openrouter[0]
    assert url == "https://openrouter.ai/api/v1/embeddings"
    assert body == {"model": "some/embed", "input": ["a", "b"]}
    assert headers["Authorization"] == "Bearer test-key"
    usage = [f for e, f in events if e == "model_usage"]
    assert [u["input_tokens"] for u in usage] == [14, 7]
    assert usage[0]["kind"] == "embedding" and usage[0]["caller"] == "rag"
    assert usage[0]["cost"] == 0.001


def test_rerank_returns_scores_in_document_order(openrouter, events):
    scores = inference.rerank("q", ["first", "second"], "some/rerank", caller="rag")
    assert scores == [0.2, 0.9]
    assert openrouter[0][0].endswith("/rerank")
    (usage,) = [f for e, f in events if e == "model_usage"]
    assert usage["kind"] == "rerank" and usage["search_units"] == 1


def test_deployed_embeddings_is_a_langchain_embeddings(openrouter):
    embeddings = inference.DeployedEmbeddings("some/embed")
    assert embeddings.embed_query("x") == [0.0, 1.0]


def test_missing_key_fails_before_any_request(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="OPENROUTER_API_KEY"):
        inference.embed(["a"], "some/embed")


def test_chat_usage_callback_logs_tokens_and_graph_path(events):
    callback = inference.UsageCallback("some/chat")
    metadata = {"langgraph_checkpoint_ns": "researcher:1|model:2", "thread_id": "t1"}
    callback.on_chat_model_start({}, [[HumanMessage("hi")]], run_id="r1", metadata=metadata)
    message = AIMessage(
        "ok",
        usage_metadata={"input_tokens": 11, "output_tokens": 4, "total_tokens": 15},
        response_metadata={"model_name": "vendor/chat", "token_usage": {"cost": 0.0}},
    )
    callback.on_llm_end(LLMResult(generations=[[ChatGeneration(message=message)]]), run_id="r1")
    (usage,) = [f for e, f in events if e == "model_usage"]
    assert usage["kind"] == "chat" and usage["model"] == "vendor/chat"
    assert usage["caller"] == "researcher|model" and usage["thread_id"] == "t1"
    assert (usage["input_tokens"], usage["output_tokens"], usage["total_tokens"]) == (11, 4, 15)
    json.dumps(usage)


def test_chat_model_has_the_usage_callback(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "test")
    model = inference.chat_model("some/model", timeout=5)
    assert model.request_timeout == 5000
    assert any(isinstance(c, inference.UsageCallback) for c in model.callbacks)


async def test_usage_callback_fires_inside_a_graph(events):
    from langchain_core.language_models import GenericFakeChatModel
    from langgraph.graph import START, StateGraph
    from typing_extensions import TypedDict

    reply = AIMessage(
        "ok", usage_metadata={"input_tokens": 3, "output_tokens": 2, "total_tokens": 5}
    )
    model = GenericFakeChatModel(
        messages=iter([reply]), callbacks=[inference.UsageCallback("fake/chat")]
    )

    class State(TypedDict):
        text: str

    async def researcher(state: State):
        return {"text": (await model.ainvoke(state["text"])).content}

    graph = StateGraph(State).add_node("researcher", researcher)
    graph = graph.add_edge(START, "researcher").compile()
    await graph.ainvoke({"text": "hi"}, {"configurable": {"thread_id": "t9"}})
    (usage,) = [f for e, f in events if e == "model_usage"]
    assert usage["caller"] == "researcher" and usage["thread_id"] == "t9"
    assert usage["total_tokens"] == 5
