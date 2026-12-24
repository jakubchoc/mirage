"""Ask a model the reviewer's question directly, one call at a time — its verdict and its speed
without the other jobs competing for it.

Two sets of cases: `tuning` (the two scenarios of run.py, which the reviewer's prompt was
written against) and `held_out` (cases the prompt was never tried on while it was written).
Each case says what the prompt's own rubric expects; a case marked None is a judgment call and
is reported, not scored.

The endpoint comes from MIRAGE_LLM_BASE (default http://127.0.0.1:1234/v1) and the key, if any,
from MIRAGE_LLM_KEY — the variables MIRAGE itself reads, MIRAGE_LLM_API and MIRAGE_LLM_EFFORT
included (mirage/llm.py: the Messages API for Anthropic's own address unless told otherwise).
Only counts and fixed names are sent (mirage/skeptic.py: sheet). The tokens reported are the
backend's own figures.

Usage: python ask_directly.py <repo-root> <model-id> [times-per-case] [tuning|held_out|all]"""
import json, os, statistics, sys, time
sys.path.insert(0, sys.argv[1])
from mirage.llm import Llm, api_for, effort_from
from mirage.skeptic import _CHECK_SYSTEM, _KINDS, _verdict, Case, Tally, by_rule, sheet

MODEL = sys.argv[2]
TIMES = int(sys.argv[3]) if len(sys.argv) > 3 else 3
WHICH = sys.argv[4] if len(sys.argv) > 4 else "all"
BASE = os.environ.get("MIRAGE_LLM_BASE") or "http://127.0.0.1:1234/v1"
llm = Llm(BASE, MODEL, os.environ.get("MIRAGE_LLM_KEY") or None,
          api=api_for(BASE, os.environ.get("MIRAGE_LLM_API")), effort=effort_from(os.environ.get("MIRAGE_LLM_EFFORT")))

FILE_KIND = next((kind for kind, text in _KINDS.items() if "file" in text.lower() or "travers" in text.lower()), "SQLi")
SQL = dict(kind="SQLi", confirmed=True, tells=("sql_error",), shown=("sql_error", "stack_trace"))
two_of_four = Tally(4, 2, 0, ((200, 2), (500, 2)), 13, 130)
clean = lambda n: Tally(n, 0, 0, ((200, n),), 26, 48)

# (name, set, what the rubric expects: True holds / False doubt / None a judgment call, case)
CASES = [
    ("A_visitors_use_the_path_too", "tuning", True,
     Case("/p", **SQL, probing=two_of_four, visitors=Tally(4, 0, 0, ((200, 4),), 26, 39))),
    ("B_nobody_else_uses_the_path", "tuning", False,
     Case("/p", **SQL, probing=two_of_four)),
    ("strong_many_to_compare", "held_out", True,
     Case("/p", **SQL, probing=Tally(8, 6, 0, ((500, 6), (200, 2)), 20, 410), ordinary=clean(5), visitors=clean(40))),
    ("page_broken_for_everyone", "held_out", False,
     Case("/p", **SQL, probing=two_of_four, visitors=Tally(12, 5, 0, ((200, 7), (500, 5)), 26, 130))),
    ("his_ordinary_requests_get_it_too", "held_out", False,
     Case("/p", **SQL, probing=Tally(4, 3, 0, ((500, 3), (200, 1)), 20, 130),
          ordinary=Tally(6, 4, 0, ((500, 4), (200, 2)), 20, 130))),
    ("only_an_echo", "held_out", False,
     Case("/p", **SQL, probing=Tally(5, 3, 3, ((200, 5),), 30, 90), visitors=clean(10))),
    ("a_single_answer", "held_out", False,
     Case("/p", **SQL, probing=Tally(6, 1, 0, ((200, 5), (500, 1)), 20, 130), visitors=clean(15))),
    ("file_read_with_comparison", "held_out", True,
     Case("/p", kind=FILE_KIND, confirmed=True, tells=("file_content",), shown=("file_content",),
          probing=Tally(3, 2, 0, ((200, 3),), 40, 1900), ordinary=clean(2), visitors=clean(9))),
    ("suspected_far_larger_answer", "held_out", True,
     Case("/p", kind="SQLi", confirmed=False, tells=("larger",), shown=(),
          probing=Tally(5, 2, 0, ((200, 5),), 40, 9000), visitors=clean(30))),
    ("one_visitor_to_compare", "held_out", None,
     Case("/p", **SQL, probing=two_of_four, visitors=clean(1))),
    ("some_echoed_some_not", "held_out", None,
     Case("/p", **SQL, probing=Tally(6, 4, 2, ((200, 2), (500, 4)), 20, 130), visitors=clean(8))),
    ("input_only_in_unseen_bodies", "held_out", None,
     Case("/p", **SQL, unseen=Tally(3, 2, 0, ((500, 2), (200, 1)), 20, 130), visitors=clean(20))),
]

word = {True: "holds", False: "doubt", None: "judgment call"}
rows, seconds, scored, agreed, unusable = [], [], 0, 0, 0
tokens_in, tokens_out = [], []
for name, group, expected, case in CASES:
    if WHICH not in ("all", group):
        continue
    verdicts, took, because = [], [], ""
    for _ in range(TIMES):
        started = time.time()
        answer = llm.ask(_CHECK_SYSTEM, sheet(case))
        took.append(round(time.time() - started, 1))
        reply = answer.text if answer is not None else None
        if answer is not None and answer.tokens_in is not None and answer.tokens_out is not None:
            tokens_in.append(answer.tokens_in)
            tokens_out.append(answer.tokens_out)
        parsed = _verdict(reply)
        if parsed is None:
            verdicts.append("no reply" if reply is None else "unusable")
            unusable += 1
            continue
        verdicts.append(word[parsed[0]])
        because = because or parsed[1]
        if expected is not None:
            scored += 1
            agreed += parsed[0] == expected
    seconds += took
    rows.append({"case": name, "set": group, "rubric_expects": word[expected], "rule_alone": word[by_rule(case).upheld],
                 "model": verdicts, "seconds": took, "because": because})
print(json.dumps({"model": MODEL, "api": llm.api, "effort": llm.effort or "the backend's default",
                  "times_per_case": TIMES, "rows": rows,
                  "tokens_in_median": statistics.median(tokens_in) if tokens_in else None,
                  "tokens_out_median": statistics.median(tokens_out) if tokens_out else None,
                  "tokens_total": sum(tokens_in) + sum(tokens_out),
                  "scored_answers": scored, "as_the_rubric_expects": agreed, "unusable_or_missing": unusable,
                  "seconds_median": statistics.median(seconds) if seconds else None,
                  "seconds_max": max(seconds) if seconds else None}, indent=1))
