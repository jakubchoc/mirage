# The second look on a real model

Everything before this ran the second agent against a stand-in server that always answered
`holds` or `doubt` on command. These are the first runs with a real model in that seat: a
local one (most of this file), then a small hosted one (its own section below).

This is a lab result: one model, one machine, a toy app, a scripted handful of requests.
Read the limits.

## Setup

- **Defended app:** `shop.py` — five routes, no database, no real data; `/api/orders`
  behaves like a query that pastes its `id` in. On 127.0.0.1.
- **MIRAGE:** `edge` in front of the shop, `watch --group-by ip` in the **Autonomous** mode,
  a throwaway home directory.
- **Model:** `qwen3.6-35b-a3b` (a reasoning model, Q4) in LM Studio on `127.0.0.1:1234`, on a
  single consumer GPU. The same model did every job (analyst, false-positive check, second
  look, fix writer, decoy text), so the jobs competed for it.
- **Traffic:** four probes from one address (two answered with database error text). Two
  scenarios:
  - **A — visitors use the path too:** eight ordinary requests from another address first,
    four of them to `/api/orders`. The finding is well supported.
  - **B — nobody else uses the path:** the probes only. Nothing to compare with.
- **No autonomous attacker.** ARTEX was not part of this run.

## What happened

| run | reviewer prompt | wait | scenario | path closed after | model's verdict after | verdict | outcome |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | first | 20 s | A | 21.3 s, on the rule | 101.7 s | doubt — **wrong** | closed; the card then contradicted its own reason |
| 1 | first | 20 s | B | 22.8 s, on the rule | 81.9 s | doubt | closed; same contradiction |
| 2 | + a clarifying paragraph | 20 s | A | 21.3 s, on the rule | 169.8 s | doubt — **wrong** | closed; late doubt announced |
| 2 | + a clarifying paragraph | 20 s | B | 22.8 s, on the rule | 106.3 s | doubt | closed; late doubt announced |
| 3 | rubric | 300 s | A | 181.3 s, on the rule | never — the call timed out at 180 s | none | closed |
| 3 | rubric | 300 s | B | not closed | 102.5 s | doubt — right | **proposal**, the attacker still answered 200 |

Asked directly, one call at a time (`ask_directly.py`, rubric prompt, the same numbers):

| scenario | calls | time each | verdict |
| --- | --- | --- | --- |
| A | 3 | 47–65 s | holds, 3 of 3 ("four visitor requests yielded zero matches, contradicting the broken-page explanation") |
| B | 1 | 49 s | doubt ("zero ordinary or visitor requests exist to contradict it") |

The visitor was answered 200 in every run. The model-written fix arrived 190–250 s after the
first probe; it was relevant in every run, and named the route and the `id` parameter only in
scenario A — where visitors use them too — as designed.

## What it showed

1. **A local model is far slower than the default wait.** The rule closed the path at ~21 s;
   the model's verdict came 80–170 s after the first probe when it had to share the GPU with
   the other jobs, and once not within the 180 s the transport allows. With the default wait
   the second agent never had a say before the closure.
2. **Asked to "argue the innocent case as hard as you can", this model always doubted** —
   including a well-supported finding, once with a sentence that cited the very fact that
   refutes it ("normal visitors receive clean pages"). A reviewer that always doubts turns
   every autonomous closure into a question. A paragraph of clarification did not change it.
3. **A rubric did.** Listing the innocent explanations and what each predicts ("the page is
   broken for everyone" predicts ordinary requests get the answer too; contradicted when
   several exist and none did) gave `holds` on A three times out of three and a correctly
   reasoned `doubt` on B.
4. **Three defects in MIRAGE itself**, all fixed in the same change:
   - the closure's reason said "second look agrees" when only the rule had looked — it now
     says "the rule's second look (no model answered)";
   - a doubt that arrived after the closure appeared on the card with nothing tying it to the
     closed path — it is now announced as an alert (`SECOND LOOK DOUBTS …`), the card says
     the path is closed all the same, and the closure stands (a model that is wrong must not
     reopen a real hole; the operator has the button);
   - a second finding's verdict would have queued behind the first one's fix, which takes
     the model as long again — verdicts and fixes now run on separate lines.
5. `MIRAGE_SECOND_LOOK_WAIT` (seconds, default 20, at most 300) now sets how long an
   autonomous closure waits for the second agent.

## A hosted model: `claude-haiku-5-5`

Most operators will point MIRAGE at a hosted model, not at their own GPU. This is the first
hosted run; four things it showed were then changed and the test repeated (next section). Same
code, same prompt, no change to MIRAGE: `MIRAGE_LLM_BASE=https://api.anthropic.com/v1` (Anthropic's
OpenAI-compatible endpoint), `MIRAGE_LLM_MODEL=claude-haiku-5-5`, a key in `MIRAGE_LLM_KEY`.

**Asked directly** (`ask_directly.py`, 12 cases, 3 times each). `held out` cases were written
after the prompt and never used while it was written. The last three are judgment calls: the
rubric does not settle them, so they are reported and not scored.

| case | set | the rubric expects | the rule alone | the model |
| --- | --- | --- | --- | --- |
| `A_visitors_use_the_path_too` | tuning | holds | holds | holds, 3 of 3 |
| `B_nobody_else_uses_the_path` | tuning | doubt | holds | doubt, 3 of 3 |
| `strong_many_to_compare` | held out | holds | holds | holds, 3 of 3 |
| `page_broken_for_everyone` | held out | doubt | doubt | doubt, 3 of 3 |
| `his_ordinary_requests_get_it_too` | held out | doubt | doubt | doubt, 3 of 3 |
| `only_an_echo` | held out | doubt | doubt | doubt, 3 of 3 |
| `a_single_answer` | held out | doubt | holds | doubt, 3 of 3 |
| `file_read_with_comparison` | held out | holds | holds | holds, 3 of 3 |
| `suspected_far_larger_answer` | held out | holds | holds | holds, 3 of 3 |
| `one_visitor_to_compare` | held out | judgment call | holds | doubt, 3 of 3 |
| `some_echoed_some_not` | held out | judgment call | holds | doubt, 3 of 3 |
| `input_only_in_unseen_bodies` | held out | judgment call | holds | holds, 3 of 3 |

- **27 of 27 scored answers as the rubric expects**, every case the same three times out of
  three, no unusable reply.
- **Median 3.1 s, slowest 4.3 s** per answer.
- **About 700 tokens in and 500 out per answer** (one measured call: 696 / 492) - roughly
  $0.0003 at the list price of $0.10 / $0.50 per million tokens.
- **The model is stricter than the rule.** In four of the twelve cases (`B`, `a_single_answer`,
  `one_visitor_to_compare`, `some_echoed_some_not`) the rule alone would close and the model's
  doubt turns that into a proposal. In `some_echoed_some_not` two telling answers did not carry
  his text, yet the model doubts: it reads the rubric's "contradicted when none of them did"
  literally. (Changed afterwards - next section.)

**Live** (`run.py`, Autonomous, the default 20 s wait):

| scenario | outcome | after the first probe | the model's verdict | fix written after |
| --- | --- | --- | --- | --- |
| A | closed to the attacker, reason "second look agrees" | 4.5 s | holds, in time | 8.8 s |
| B | proposal; nothing closed, the attacker still answered 200 | 4.5 s | doubt, in time | 9.4 s |

The visitor was answered 200 in both. With a small hosted model the default wait is enough:
the second agent has its say before the closure, which the local model never managed.

Caveats for this section:

- **The held-out cases are counts I made up**, by the author of the rubric, and "expected" is
  what the rubric's own text says. They show the model follows the rubric consistently - not
  that the rubric is right about real attacks.
- **Anthropic describes that endpoint as a compatibility layer for testing and comparing
  models, not a production interface**, and it ignores `reasoning_effort`, so MIRAGE cannot
  ask for less thinking there. A native client is the follow-up if this is to be the
  recommended path. (Done - next section.)
- **A hosted model means prompts leave your network.** The second look sends counts and fixed
  names only; the analyst, the false-positive check and the decoy text still send request paths
  from the log. (Changed - next section.)
- One live run of each scenario, from one network location.

## The same test again, after four changes

The first hosted run left four things to fix. They were changed and the same two scripts were
run again the same day, on the same model with the same key.

1. **What a prompt contains.** The analyst, the false-positive check and the decoy text no
   longer send request paths, addresses, user agents, the decoy's location or its token -
   numbers and MIRAGE's own fixed words only (`tests/test_model_prompts.py`).
2. **A spend limit.** One meter in front of every model (`mirage/spend.py`): counts per job on
   the console's Models page, and a ceiling per hour.
3. **The Messages API itself** instead of the compatibility endpoint, chosen by the address.
4. **One sentence of the rubric.** Explanation 2 (the app only repeated his text) is now judged
   on the telling answers whose request did not carry the text.

**Asked directly** (`ask_directly.py`, the same 12 cases, 3 times each), three ways:

| | Messages API | compatibility endpoint | Messages API, effort `low` |
| --- | --- | --- | --- |
| scored answers as the rubric expects | 27 of 27 | 27 of 27 | 27 of 27 |
| every case the same 3 times of 3 | yes | yes | yes |
| median / slowest answer | 2.7 s / 3.9 s | 2.75 s / 3.6 s | 2.45 s / 3.2 s |
| tokens in / out per answer, median | 773 / 551 | 773 / 557 | 773 / 490 |
| tokens for the 36 answers | 47,881 | 48,036 | 45,219 |

- **Eleven cases answered as in the first run. The twelfth, `some_echoed_some_not`, went from
  doubt (3 of 3) to holds (3 of 3)** - what the new sentence was written for. That case is no
  longer held out: the sentence was written with it in view.
- **The Messages API is neither faster nor cheaper than the compatibility endpoint.** I
  expected it to be. It is the same within noise (2.7 s against 2.75 s; 47.9k against 48.0k
  tokens). What it buys is a supported interface, the effort setting, and a refusal that is
  recognised as no answer.
- **Effort `low`** gave the same 36 verdicts about 10% faster with 11% fewer output tokens.
  Too small a gain, on twelve made-up cases, to change a default; it is a setting
  (`MIRAGE_LLM_EFFORT`).
- The prompt is 77 tokens longer than in the first run (773 against 696): the longer
  explanation 2.
- The first run's median was 3.1 s. That 0.4 s is two times of day, not two versions of the
  code: the compatibility endpoint, which did not change, measured 2.75 s here.

**Live** (`run.py`, Autonomous, the default wait, Messages API):

| scenario | outcome | after the first probe | the model's verdict | fix written after | asked of the model, by MIRAGE's own count |
| --- | --- | --- | --- | --- | --- |
| A | closed to the attacker, reason "second look agrees" | 4.5 s | holds, in time | 7.7 s | 5 questions, 4,697 tokens |
| B | proposal; nothing closed, the attacker still answered 200 | 4.5 s | doubt, in time | 8.2 s | 5 questions, 4,278 tokens |

The same outcomes and the same 4.5 s as the first run; the visitor was answered 200 in both.
Everything MIRAGE asked a model about one attacker - all jobs - came to under 5,000 tokens,
between $0.001 and $0.002 at list price depending on the split between input and output. In
scenario A the fix names the route and its parameter (visitors use them too); in B it does
not (nobody else uses the path), as the rule on prompts says.

Caveats for this section:

- **The limit was exercised by unit tests, not by this run**: five questions do not reach 200.
- **The analyst's, the verifier's and the decoy writer's prompts changed and their answers
  were not evaluated** - neither before nor now. Whether the analyst reads an incident as well
  from the plainer sheet is unmeasured; `benchmarks/RESULTS.md` predates the change.
- **The decoy writer no longer sees the app's real endpoints**, so its text is more generic by
  construction. How much less convincing that makes a decoy was not measured.
- Still one model, one day, one network location, four scripted probes.

## What this does NOT show

- **That the rubric prompt is good in general.** It was written after seeing the local model
  fail on two scenarios and first checked on the same two - tuning, not validation. The ten
  held-out cases are a first validation, with the limits named in the section above.
- **Anything about other models.** Two were tried. Whether the hosted one needed the rubric
  was not tested: it was never asked with the first prompt.
- **Anything about a real attacker.** The traffic is four scripted probes. An autonomous
  agent (ARTEX) or a real scanner produces different numbers — more requests, other paths,
  other pacing — and was not run here.
- **The verifier and the analyst.** Their verdicts on this model were not examined.
- Timing is for one GPU with every job on one model. Giving the second look its own model
  (the console's Models page) removes the competition; that was not measured.

## Reproduce

```
# a model server on 127.0.0.1:1234 with <model-id> loaded
python experiments/second_look/run.py . <work-dir> <model-id>               # default wait
python experiments/second_look/run.py . <work-dir> <model-id> 300 nofix     # wait for the model
python experiments/second_look/ask_directly.py . <model-id> 3 all

# a hosted model instead: the same scripts read MIRAGE_LLM_BASE and MIRAGE_LLM_KEY
#   MIRAGE_LLM_BASE=https://api.anthropic.com/v1  MIRAGE_LLM_KEY=<key>  model-id claude-haiku-5-5
#   MIRAGE_LLM_API=openai     the compatibility endpoint instead of the Messages API
#   MIRAGE_LLM_EFFORT=low     less thinking (Messages API only)

# a standing lab for a live attacker (front door, edge, watch, visitors, a call cap on the model)
python experiments/second_look/lab.py . <work-dir> <model-id> 60
```
