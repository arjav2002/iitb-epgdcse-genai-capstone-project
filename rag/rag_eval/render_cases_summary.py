#!/usr/bin/env python3
"""Render rag_eval/cases.jsonl into rag_eval/results/cases_summary.html.

Read-only on the cases file; writes only the HTML summary.
"""
import collections
import hashlib
import html
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent
SRC = BASE / "cases.jsonl"
OUT = BASE / "results" / "cases_summary.html"
CORPUS_CHUNKS = 3998

rows = [json.loads(line) for line in SRC.read_text(encoding="utf-8").splitlines() if line.strip()]
sha = hashlib.sha256(SRC.read_bytes()).hexdigest().upper()
src_label = SRC.relative_to(BASE.parent).as_posix()

esc = lambda s: html.escape(str(s), quote=True)

n = len(rows)
types = collections.Counter(r["type"] for r in rows)
fams = collections.Counter(r["family"] for r in rows)
diffs = collections.Counter(r["difficulty"] for r in rows)
basis = collections.Counter(r["label_basis"] for r in rows)
docs = len({d for r in rows for d in r["gold_doc_ids"]})
surfaces = collections.Counter(s for r in rows for s in r["engine_surface"])
answer_rows = [r for r in rows if r["type"] == "answer"]
single_chunk = sum(1 for r in answer_rows if len(r["gold_chunk_ids"]) == 1)
multi_chunk = sum(1 for r in answer_rows if len(r["gold_chunk_ids"]) > 1)
vague = sum(c for family, c in fams.items() if family.endswith("_vague"))
maxfam = max(fams.values())

CSS = """  :root{
     --bg:#ffffff; --panel:#f8fafc; --panel2:#e4eaf1; --line:#cbd5e1;
     --text:#0f172a; --muted:#475569; --accent:#0369a1;
     --green:#15803d; --red:#b91c1c; --violet:#6d28d9;
   }
   *{box-sizing:border-box}
   body{margin:0 auto;max-width:1240px;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
        background:var(--bg);color:var(--text);line-height:1.55;padding:32px;font-size:15px}
   h1{font-size:28px;margin:0 0 4px}
   h2{font-size:19px;margin:34px 0 12px;border-left:4px solid var(--accent);padding-left:10px}
   .sub{color:var(--muted);margin:0 0 24px;font-size:14px}
   .cards{display:flex;gap:16px;flex-wrap:wrap}
   .card{background:var(--panel);border:1px solid var(--line);border-radius:12px;
         padding:16px 20px;min-width:150px;flex:1;box-shadow:0 1px 2px rgba(15,23,42,.06)}
   .card .num{font-size:30px;font-weight:700;color:var(--accent)}
   .card .lbl{color:var(--muted);font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.04em}
   .note{background:rgba(3,105,161,.07);border:1px solid rgba(3,105,161,.30);
         border-radius:10px;padding:12px 16px;margin:0 0 24px;font-size:14px;color:var(--text)}
   table{width:100%;border-collapse:collapse;background:var(--panel);
         border:1px solid var(--line);border-radius:12px;overflow:hidden;
         box-shadow:0 1px 2px rgba(15,23,42,.06)}
   th,td{padding:10px 14px;text-align:left;font-size:15px;border-bottom:1px solid var(--line)}
   th{background:var(--panel2);color:var(--text);font-weight:700;text-transform:uppercase;
      font-size:13px;letter-spacing:.03em}
   tr:last-child td{border-bottom:none}
   td.n{font-variant-numeric:tabular-nums;text-align:right}
   .bar{height:8px;border-radius:4px;background:#d6dee8;position:relative;min-width:120px}
   .bar>span{display:block;height:100%;border-radius:4px;background:var(--accent)}
   .pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:700}
   .pill.static{background:rgba(21,128,61,.13);color:var(--green)}
   .pill.neg{background:rgba(185,28,28,.11);color:var(--red)}
   .pill.diag{background:rgba(109,40,217,.11);color:var(--violet)}
   .grid2{display:grid;grid-template-columns:1fr 1fr;gap:20px}
   @media(max-width:760px){.grid2{grid-template-columns:1fr}}
   .foot{color:var(--muted);font-size:13px;margin-top:36px}
   code{background:#e8eef5;color:#0f172a;padding:1px 6px;border-radius:5px;font-size:13px}
   details{margin:18px 0}
   summary{cursor:pointer;color:var(--accent);font-weight:700;font-size:16px}
   .q{max-width:320px}
   .a{max-width:320px;font-size:14px}
   .meta{font-size:12px;color:var(--muted);max-width:250px;word-break:break-word}
   .chk{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;max-width:250px;word-break:break-all}"""

p = []
p.append(
    '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
    '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
    '<title>CVE RAG Benchmark — Static Case Summary</title>\n<style>\n' + CSS + '\n</style>\n</head>\n<body>\n'
)
p.append('  <h1>CVE RAG Benchmark — Static Case Summary</h1>\n')
p.append(
    '  <p class="sub">File: <code>' + esc(src_label) + '</code> · benchmark_id: <code>'
    + esc(rows[0]["benchmark_id"]) + '</code> · sha256: <code>' + sha + '</code></p>\n\n'
)
p.append(
    '  <div class="note"><b>Frozen by design.</b> All ' + str(n) + ' cases are <code>split: "static"</code>. '
    'There is no tuning or validation bucket — the use cases never change at any stage. '
    'This is a <b>retrieval-only</b> benchmark: no answer generation and no LLM judge. '
    '<code>gold_answer</code> and <code>required_points</code> are kept in the cases file for a later '
    'judge but are not scored here. The ' + str(types["answer"]) + ' answer cases include ' + str(vague)
    + ' vague/under-specified variants to stress retrieval.</div>\n\n'
)

p.append('  <div class="cards">\n')
cards = [
    (n, "Total cases", ""),
    (n, "Static / frozen", "color:var(--green)"),
    (types["answer"], "Answer cases", ""),
    (types["hallucination"], "Hallucination cases", "color:var(--red)"),
    (docs, "Distinct gold documents", ""),
]
for num, lbl, style in cards:
    attr = ' style="' + style + '"' if style else ""
    p.append('    <div class="card"><div class="num"' + attr + '>' + str(num)
             + '</div><div class="lbl">' + lbl + '</div></div>\n')
p.append('  </div>\n\n')

p.append(
    '  <h2>Categories (' + str(len(fams)) + ' families)</h2>\n  <table>\n'
    '    <thead><tr><th>Family</th><th>What it tests</th><th class="n">Cases</th><th>Share</th></tr></thead>\n'
    '    <tbody>\n'
)
fdesc = {
    "answer_sops": "Change approval, maintenance windows, CI ownership, CVE incident response, upgrade/patch close-out (SOPs)",
    "answer_sops_vague": "Under-specified SOP questions that omit exact document wording",
    "answer_policy": "CISA BOD/SSVC, FedRAMP, NCSC, NIST SP 800, OWASP guidance (policies)",
    "answer_policy_vague": "Under-specified policy questions that omit exact document wording",
    "answer_lifecycle": "Product EOL, version skew, support windows, upgrade and downgrade paths (lifecycle docs)",
    "answer_lifecycle_vague": "Under-specified lifecycle questions that omit exact product/version wording",
    "hallucination_unsupported": "Topics absent from all " + format(CORPUS_CHUNKS, ",")
                                 + " corpus chunks; retrieved text must not match them",
}
for fam, cnt in sorted(fams.items(), key=lambda kv: -kv[1]):
    w = round(cnt / maxfam * 100)
    pill = "pill neg" if fam.startswith("hallucination") else "pill static"
    p.append(
        '      <tr><td><span class="' + pill + '">' + esc(fam) + '</span></td><td>'
        + esc(fdesc.get(fam, "")) + '</td><td class="n">' + str(cnt)
        + '</td><td><div class="bar"><span style="width:' + str(w) + '%"></span></div></td></tr>\n'
    )
p.append('    </tbody>\n  </table>\n\n')

p.append(
    '  <div class="grid2">\n    <div>\n      <h2>Difficulty levels</h2>\n      <table>\n'
    '        <thead><tr><th>Level</th><th class="n">Cases</th></tr></thead>\n        <tbody>\n'
)
for lvl in ("easy", "medium", "hard"):
    p.append('          <tr><td>' + lvl.capitalize() + '</td><td class="n">' + str(diffs[lvl]) + '</td></tr>\n')
p.append(
    '        </tbody>\n      </table>\n    </div>\n    <div>\n'
    '      <h2>Label basis</h2>\n      <table>\n'
    '        <thead><tr><th>Basis</th><th class="n">Cases</th></tr></thead>\n        <tbody>\n'
)
for key in ("db_text_verified", "db_absence_verified"):
    p.append('          <tr><td><code>' + esc(key) + '</code></td><td class="n">'
             + str(basis[key]) + '</td></tr>\n')
p.append('        </tbody>\n      </table>\n    </div>\n  </div>\n\n')

p.append(
    '  <h2>Scoring &amp; label signals</h2>\n  <table>\n'
    '    <thead><tr><th>Signal</th><th class="n">Count</th><th>Notes</th></tr></thead>\n    <tbody>\n'
)
signals = [
    ("With chunk labels (<code>gold_chunk_ids</code>)", sum(1 for r in rows if r["gold_chunk_ids"]),
     "Primary retrieval label; " + str(single_chunk) + " answer cases have one gold chunk, "
     + str(multi_chunk) + " have multiple"),
    ("With document labels (<code>gold_doc_ids</code>)", sum(1 for r in rows if r["gold_doc_ids"]),
     "Secondary retrieval label"),
    ("With <code>required_points</code>", sum(1 for r in rows if r["required_points"]),
     "Deferred — retained for the later LLM judge, not scored now"),
    ("With <code>forbidden_points</code>", sum(1 for r in rows if r["forbidden_points"]),
     "Deferred — answer-level constraint, not scored now"),
    ("Hallucination rules (<code>must_not_retrieve</code>)", sum(1 for r in rows if r["must_not_retrieve"]),
     "Forbidden-topic phrases checked against retrieved chunk text"),
    ("Distinct gold documents", docs, "Coverage across the corpus"),
    ("Engine surface: <code>rag.search</code>", surfaces["rag.search"], "All cases evaluated through search()"),
    ("Engine surface: <code>rag.answer</code>", surfaces["rag.answer"], "Listed for the future answer-generation layer"),
]
for label, cnt, note in signals:
    p.append('    <tr><td>' + label + '</td><td class="n">' + str(cnt) + '</td><td>' + note + '</td></tr>\n')
p.append('    </tbody>\n  </table>\n\n')

p.append(
    '  <h2>How a case is scored</h2>\n  <table>\n'
    '    <thead><tr><th>Layer</th><th>Signal</th><th>Use</th></tr></thead>\n    <tbody>\n'
    '      <tr><td>Primary</td><td>Answer cases: gold chunk appears in top-k (<code>chunk_hit</code>)</td>'
    '<td><span class="pill static">main grade + gate</span></td></tr>\n'
    '      <tr><td>Secondary</td><td><code>doc_hit</code>, chunk/doc recall, chunk/doc MRR</td>'
    '<td><span class="pill diag">diagnostic</span></td></tr>\n'
    '      <tr><td>Negative</td><td>Hallucination cases: forbidden topic phrases absent from retrieved chunk text</td>'
    '<td><span class="pill neg">zero-fabrication gate</span></td></tr>\n'
    '      <tr><td>Deferred</td><td><code>gold_answer</code>, <code>required_points</code>, '
    '<code>forbidden_points</code></td><td><span class="pill diag">later LLM judge</span></td></tr>\n'
    '      <tr><td>Breakdown</td><td>Score sliced by <code>type</code> · <code>family</code> · '
    '<code>difficulty</code></td><td><span class="pill diag">diagnostic</span></td></tr>\n'
    '    </tbody>\n  </table>\n\n'
)
p.append(
    '  <div class="note"><b>Pass gate:</b> <code>chunk_hit_rate &gt;= 0.90</code> <b>and</b> '
    '<code>0</code> fabricated hallucination cases. '
    'Run traces are written as JSON to <code>rag_eval/results/</code> for the later LLM-generated HTML report.</div>\n\n'
)


def fmt_list(value):
    return ", ".join(esc(v) for v in value) if value else "—"


def fmt_mnr(value):
    if not value:
        return "—"
    topic = esc(value.get("topic", ""))
    phrases = fmt_list(value.get("phrases", []))
    return "<b>" + topic + "</b><br>" + phrases


p.append(
    '  <details>\n    <summary>Case inventory (' + str(n) + ')</summary>\n  <table>\n'
    '    <thead><tr><th>Case ID</th><th>Type</th><th>Family</th><th>Difficulty</th>'
    '<th class="q">Question</th><th class="a">Gold answer</th>'
    '<th>Gold chunk IDs</th><th>Required points</th><th>Forbidden topic / phrases</th></tr></thead>\n    <tbody>\n'
)
for r in rows:
    pill = "pill neg" if r["type"] == "hallucination" else "pill static"
    p.append(
        '      <tr><td><code>' + esc(r["case_id"]) + '</code></td><td><span class="' + pill + '">'
        + esc(r["type"]) + '</span></td><td>' + esc(r["family"]) + '</td><td>'
        + esc(r["difficulty"]) + '</td><td class="q">' + esc(r["question"])
        + '</td><td class="a">' + esc(r["gold_answer"])
        + '</td><td class="chk">' + fmt_list(r["gold_chunk_ids"])
        + '</td><td class="meta">' + fmt_list(r["required_points"])
        + '</td><td class="meta">' + fmt_mnr(r["must_not_retrieve"]) + '</td></tr>\n'
    )
p.append('    </tbody>\n  </table>\n  </details>\n\n')

p.append('  <p class="foot">' + str(n) + ' static cases · retrieval-only · no split variants · '
         'use cases never change · no other files affected.</p>\n</body>\n</html>\n')

OUT.write_text("".join(p), encoding="utf-8")
print("updated", OUT)
print("cases", n, "types", dict(types), "families", dict(fams), "difficulty", dict(diffs))
print("sha256", sha)
