"""True-RAGAS (decomposed) LLM adapter for the eval harness — drop-in replacement for llm_adapter.py.

Difference from llm_adapter.py: instead of one holistic 0..1 score per metric, this implements the
actual RAGAS pipelines (claim decomposition + verification, question generation + embedding similarity,
statement TP/FP/FN -> F1). The judge runs at temperature=0 for reproducibility, so it uses a model that
ALLOWS temperature=0 (DeepSeek by default) rather than a gpt-5 reasoning model.

Same public surface as llm_adapter.py (active / GENERATE / JUDGE), so to switch:
    mv llm_adapter.py llm_adapter_holistic.py   &&   mv llm_adapter_ragas.py llm_adapter.py

What runs where:
  - All chat/decomposition steps  -> OpenRouter (DeepSeek), temperature=0.
  - The embedding steps (answer_relevancy cosine, answer_correctness semantic term)
    -> your LOCAL bge-large (offline, free) — NOT an online embedder.

Setup:
  pip install openai sentence-transformers
  export OPENROUTER_API_KEY=sk-or-...
  # optional overrides:
  export RAG_GEN_MODEL=deepseek/deepseek-chat        # writes the answer from context
  export RAG_JUDGE_MODEL=deepseek/deepseek-chat      # decomposes + scores (temp=0 capable)
  export RAG_JUDGE_EMBED=BAAI/bge-large-en-v1.5       # local embedder for the cosine steps

RAGAS methods implemented:
  faithfulness        = supported_claims / total_claims          (2 LLM calls)
  answer_relevancy    = mean cos( embed(gen_questions), embed(question) )   (1 LLM call + local embed)
  answer_correctness  = 0.75 * F1(TP,FP,FN vs reference) + 0.25 * cos(embed(answer), embed(reference))
                                                                  (1 LLM call + local embed)

PRIVACY: question, generated answer and retrieved context (incl. internal SOP text) go to OpenRouter /
the chosen model. The embedding step stays local. The key is read from env and never written to a file.
"""
import os, re, json, sys

GEN_MODEL   = os.getenv("RAG_GEN_MODEL",   "deepseek/deepseek-chat")
JUDGE_MODEL = os.getenv("RAG_JUDGE_MODEL", "deepseek/deepseek-chat")
EMBED_MODEL = os.getenv("RAG_JUDGE_EMBED", "BAAI/bge-large-en-v1.5")
N_GEN_Q     = int(os.getenv("RAG_RELEVANCY_QUESTIONS", "3"))   # RAGAS default ~3

_client = None
_emb = None
_warned = False


def active() -> bool:
    """On only when an OpenRouter key is present (so no key => retrieval-only, no network)."""
    return bool(os.getenv("OPENROUTER_API_KEY"))


def _warn_once(where, e):
    global _warned
    if not _warned:
        print(f"\n[llm_adapter_ragas] {where} call FAILED: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        _warned = True


# ---------------------------------------------------------------- OpenRouter chat (temp=0)
def _c():
    global _client
    if _client is None:
        from openai import OpenAI                      # pip install openai
        _client = OpenAI(base_url="https://openrouter.ai/api/v1", api_key=os.environ["OPENROUTER_API_KEY"])
    return _client


def _chat(model, system, user, max_tokens=1024):
    r = _c().chat.completions.create(
        model=model, temperature=0, max_tokens=max_tokens,       # temp=0 OK on DeepSeek (not gpt-5)
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}])
    return (r.choices[0].message.content or "").strip()


def _json(model, system, user, max_tokens=1024, default=None):
    """Chat call that must return JSON; tolerant of ```json fences and stray prose."""
    try:
        out = _chat(model, system, user, max_tokens)
    except Exception as e:
        _warn_once("json", e)
        return default
    m = re.search(r"\{.*\}|\[.*\]", out, re.S)          # first JSON object/array
    try:
        return json.loads(m.group(0) if m else out)
    except Exception:
        return default


# ---------------------------------------------------------------- local bge embedder (offline)
def _embedder():
    global _emb
    if _emb is None:
        from sentence_transformers import SentenceTransformer
        _emb = SentenceTransformer(EMBED_MODEL)        # uses the offline HF cache like the retriever
    return _emb


def _cos(a, b):
    import numpy as np
    va = np.asarray(a, dtype=float); vb = np.asarray(b, dtype=float)
    na = (va @ va) ** 0.5; nb = (vb @ vb) ** 0.5
    return float(va @ vb / (na * nb)) if na and nb else 0.0


def _embed(texts):
    e = _embedder()
    return e.encode(texts, normalize_embeddings=False)


_IDK = ("not in the documents", "cannot answer", "no answer", "i don't know", "i do not know")

def _noncommittal(answer: str) -> bool:
    a = (answer or "").strip().lower()
    return (not a) or any(p in a for p in _IDK) or a.startswith("[generation error")


# ---------------------------------------------------------------- generation (answer from context)
def generate(question, contexts):
    ctx = "\n\n".join(f"[{i+1}] {c}" for i, c in enumerate(contexts)) or "(no context retrieved)"
    system = ("Answer ONLY using the provided context. If the context does not contain the answer, "
              "reply exactly: not in the documents. Be concise and factual; do not add outside knowledge.")
    user = f"Context:\n{ctx}\n\nQuestion: {question}\n\nAnswer:"
    try:
        return _chat(GEN_MODEL, system, user)
    except Exception as e:
        _warn_once("generate", e)
        return f"[generation error: {e}]"


# ---------------------------------------------------------------- RAGAS: FAITHFULNESS
# step 1: break the answer into atomic factual claims; step 2: verify each against the context.
def _faithfulness(answer, contexts):
    if _noncommittal(answer):
        ctx = "\n\n".join(contexts or [])
        # an honest "not in the documents" when the context truly lacks it is faithful.
        v = _json(JUDGE_MODEL,
                  'You output ONLY JSON: {"supported": true|false}.',
                  f"Context:\n{ctx}\n\nThe answer was 'not in the documents'. Is it TRUE that the context "
                  f"does not contain the answer (i.e. the refusal is justified)?", 60, {"supported": True})
        return 1.0 if (v or {}).get("supported", True) else 0.0

    claims = _json(JUDGE_MODEL,
                   'You output ONLY JSON: {"claims": ["...", "..."]}. Break the text into short, atomic, '
                   'self-contained factual statements. No opinions, no duplicates.',
                   f"Text:\n{answer}", 800, {"claims": []})
    claims = (claims or {}).get("claims", []) if isinstance(claims, dict) else []
    if not claims:
        return 1.0                          # nothing factual to contradict

    ctx = "\n\n".join(contexts or [])
    numbered = "\n".join(f"{i+1}. {c}" for i, c in enumerate(claims))
    verdicts = _json(JUDGE_MODEL,
                     'You output ONLY JSON: {"verdicts": [1,0,...]} with one entry per statement, in order. '
                     '1 = the statement can be directly inferred from the Context, 0 = it cannot.',
                     f"Context:\n{ctx}\n\nStatements:\n{numbered}", 400, {"verdicts": []})
    v = (verdicts or {}).get("verdicts", []) if isinstance(verdicts, dict) else []
    v = [1 if int(x) == 1 else 0 for x in v][:len(claims)]
    return sum(v) / len(claims) if v else 0.0


# ---------------------------------------------------------------- RAGAS: ANSWER RELEVANCY
# generate questions the answer would answer, embed them, cosine to the real question, average.
def _answer_relevancy(question, answer):
    if _noncommittal(answer):
        return 0.0                          # a non-answer is not relevant (RAGAS penalizes)
    gen = _json(JUDGE_MODEL,
                f'You output ONLY JSON: {{"questions": ["...", ...]}} with exactly {N_GEN_Q} questions that '
                f'the Answer below would directly and fully answer. Vary the phrasing.',
                f"Answer:\n{answer}", 400, {"questions": []})
    qs = (gen or {}).get("questions", []) if isinstance(gen, dict) else []
    qs = [q for q in qs if isinstance(q, str) and q.strip()][:N_GEN_Q]
    if not qs:
        return 0.0
    try:
        qv = _embed([question] + qs)
        sims = [_cos(qv[0], qv[i]) for i in range(1, len(qv))]
        return max(0.0, min(1.0, sum(sims) / len(sims)))
    except Exception as e:
        _warn_once("relevancy-embed", e)
        return 0.0


# ---------------------------------------------------------------- RAGAS: ANSWER CORRECTNESS
# factual F1 over TP/FP/FN statements vs the reference, blended with semantic (embedding) similarity.
def _answer_correctness(answer, ground_truth, w_factual=0.75):
    if not ground_truth:
        return 0.0
    cls = _json(JUDGE_MODEL,
                'You compare a candidate answer to a reference answer and output ONLY JSON: '
                '{"TP": <int>, "FP": <int>, "FN": <int>}. '
                'TP = statements present in BOTH (same meaning). '
                'FP = statements in the candidate but NOT supported by the reference. '
                'FN = statements in the reference but MISSING from the candidate.',
                f"Reference:\n{ground_truth}\n\nCandidate:\n{answer}", 300, {"TP": 0, "FP": 0, "FN": 0})
    cls = cls or {}
    tp = float(cls.get("TP", 0)); fp = float(cls.get("FP", 0)); fn = float(cls.get("FN", 0))
    f1 = tp / (tp + 0.5 * (fp + fn)) if (tp + fp + fn) > 0 else 0.0
    try:
        av = _embed([answer or "", ground_truth]); sem = max(0.0, _cos(av[0], av[1]))
    except Exception as e:
        _warn_once("correctness-embed", e); sem = 0.0
    return max(0.0, min(1.0, w_factual * f1 + (1 - w_factual) * sem))


# ---------------------------------------------------------------- dispatch (harness interface)
def judge(metric, question=None, answer=None, contexts=None, ground_truth=None,
          required_points=None, forbidden_points=None):
    try:
        if metric == "faithfulness":
            return _faithfulness(answer, contexts)
        if metric == "answer_relevancy":
            return _answer_relevancy(question, answer)
        if metric == "answer_correctness":
            return _answer_correctness(answer, ground_truth)
    except Exception as e:
        _warn_once(f"judge/{metric}", e)
    return 0.0


# the harness checks these two names
GENERATE = generate
JUDGE = judge
