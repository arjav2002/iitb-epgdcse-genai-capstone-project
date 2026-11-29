"""The inference module: every model call logs one `model_usage` event. No real HTTP calls."""

import json

import httpx
import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, LLMResult

from capstone import inference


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
    vectors = inference.embed(["a", "b", "c"], "some/embed", batch=2)
    assert vectors == [[0.0, 1.0], [1.0, 1.0], [0.0, 1.0]]
    assert len(openrouter) == 2
    url, body, headers = openrouter[0]
    assert url == "https://openrouter.ai/api/v1/embeddings"
    assert body == {"model": "some/embed", "input": ["a", "b"]}
    assert headers["Authorization"] == "Bearer test-key"
    usage = [f for e, f in events if e == "model_usage"]
    assert [u["input_tokens"] for u in usage] == [14, 7]
    assert usage[0]["kind"] == "embedding"
    assert usage[0]["cost"] == 0.001


def test_rerank_returns_scores_in_document_order(openrouter, events):
    scores = inference.rerank("q", ["first", "second"], "some/rerank")
    assert scores == [0.2, 0.9]
    assert openrouter[0][0].endswith("/rerank")
    (usage,) = [f for e, f in events if e == "model_usage"]
    assert usage["kind"] == "rerank" and usage["search_units"] == 1


def test_missing_key_fails_before_any_request(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="OPENROUTER_API_KEY"):
        inference.embed(["a"], "some/embed")


def test_chat_usage_callback_logs_tokens_and_the_thread(events):
    callback = inference.UsageCallback("some/chat")
    metadata = {"thread_id": "t1"}
    callback.on_chat_model_start({}, [[HumanMessage("hi")]], run_id="r1", metadata=metadata)
    message = AIMessage(
        "ok",
        usage_metadata={"input_tokens": 11, "output_tokens": 4, "total_tokens": 15},
        response_metadata={"model_name": "vendor/chat", "token_usage": {"cost": 0.0}},
    )
    callback.on_llm_end(LLMResult(generations=[[ChatGeneration(message=message)]]), run_id="r1")
    (usage,) = [f for e, f in events if e == "model_usage"]
    assert usage["kind"] == "chat" and usage["model"] == "vendor/chat"
    assert usage["thread_id"] == "t1"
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
    assert usage["thread_id"] == "t9"
    assert usage["total_tokens"] == 5


LOCAL = {
    "providers": {
        "openrouter": {
            "kind": "openrouter",
            "base_url": "https://openrouter.ai/api/v1",
            "api_key_env": "OPENROUTER_API_KEY",
        },
        "local": {"kind": "openai", "base_url": "http://localhost:11434/v1"},
    },
    "models": {"local/embed": "local", "local/chat": "local"},
}


def test_a_model_can_run_on_a_local_server_without_a_key(openrouter, events, monkeypatch):
    from capstone.settings import Inference

    monkeypatch.delenv("OPENROUTER_API_KEY")
    config = Inference.model_validate(LOCAL)
    assert inference.embed(["a"], "local/embed", config=config) == [[0.0, 1.0]]
    url, body, headers = openrouter[0]
    assert url == "http://localhost:11434/v1/embeddings" and "Authorization" not in headers
    (usage,) = [f for e, f in events if e == "model_usage"]
    assert usage["provider"] == "local"
    with pytest.raises(RuntimeError, match="OPENROUTER_API_KEY"):
        inference.embed(["a"], "other/embed", config=config)  # still OpenRouter


def test_a_local_chat_model_uses_the_openai_client():
    from langchain_openai import ChatOpenAI

    from capstone.settings import Inference

    model = inference.chat_model("local/chat", timeout=5, config=Inference.model_validate(LOCAL))
    assert isinstance(model, ChatOpenAI)
    assert model.openai_api_base == "http://localhost:11434/v1" and model.request_timeout == 5


def test_a_model_gets_the_request_params_of_its_model_card():
    from capstone.settings import Inference

    params = {"temperature": 0.6, "top_p": 0.95, "top_k": 20, "min_p": 0}
    models = {**LOCAL["models"], "local/plain": "local"}
    config = Inference.model_validate({**LOCAL, "models": models, "params": {"local/chat": params}})
    model = inference.chat_model("local/chat", config=config)
    assert model.temperature == 0.6 and model.top_p == 0.95
    assert model.extra_body == {"top_k": 20, "min_p": 0}  # not in the OpenAI API
    other = inference.chat_model("local/plain", config=config)
    assert other.temperature == 0 and other.extra_body is None


TOOLS = [{"type": "function", "function": {"name": n}} for n in ("Result", "get_cve")]


def test_a_forced_tool_call_written_as_text_becomes_the_tool_call(events):
    text = AIMessage('Result\n{"answer": "P1", "citations": []}', id="m1")
    fixed = inference.text_tool_call(text, TOOLS, "required")
    assert fixed.content == "" and fixed.tool_calls[0]["name"] == "Result"
    assert fixed.tool_calls[0]["args"] == {"answer": "P1", "citations": []}
    assert [f["tool"] for e, f in events if e == "text_tool_call"] == ["Result"]
    only = inference.text_tool_call(AIMessage('{"answer": "P1"}'), TOOLS[:1], "any")
    assert only.tool_calls[0]["name"] == "Result"  # one bound tool: the name is optional


def test_text_stays_text_unless_it_is_a_forced_call_of_a_bound_tool():
    keep = [
        (AIMessage('Result\n{"answer": "P1"}'), TOOLS, None),  # not forced
        (AIMessage('Result\n{"answer": "P1"}'), TOOLS, "auto"),
        (AIMessage('{"answer": "P1"}'), TOOLS, "required"),  # no name and two tools
        (AIMessage('Other\n{"answer": "P1"}'), TOOLS, "required"),  # not a bound tool
        (AIMessage("Result\nnot json"), TOOLS, "required"),
        (AIMessage('Result\n["a list"]'), TOOLS, "required"),
    ]
    for message, tools, choice in keep:
        assert inference.text_tool_call(message, tools, choice) is message
    real = AIMessage("", tool_calls=[{"name": "get_cve", "args": {}, "id": "c1"}])
    assert inference.text_tool_call(real, TOOLS, "required") is real


def test_an_unknown_provider_fails_validation():
    from pydantic import ValidationError

    from capstone.settings import Inference

    with pytest.raises(ValidationError, match="unknown inference providers"):
        Inference.model_validate({"models": {"m": "nowhere"}})


def test_another_process_reads_the_inference_section_of_capstone_config(monkeypatch, tmp_path):
    import pathlib

    data = json.loads(pathlib.Path("configs/base.json").read_text(encoding="utf-8"))
    data["inference"]["providers"]["local"] = LOCAL["providers"]["local"]
    data["inference"]["models"] = {"x/embed": "local"}
    path = tmp_path / "config.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setenv("CAPSTONE_CONFIG", str(path))
    monkeypatch.setattr(inference, "_config", None)
    assert inference.endpoint("x/embed")[0] == "local"
    monkeypatch.setattr(inference, "_config", None)
