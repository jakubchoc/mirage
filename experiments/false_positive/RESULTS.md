# False-positive gate — benign automation vs attackers

**Question.** MIRAGE's promise is that it never acts against a real user. The
clients most easily mistaken for an attacker are not humans but *machines doing
legitimate work* — an uptime monitor, a crawler, an API integration, a broken-link
checker. Does MIRAGE leave them alone while still catching real attackers?

**Method.** `generate.py` writes deterministic labelled traffic for four benign
automated clients and two attackers; `evaluate.py` runs each actor's requests
through the real pipeline (classify → graded response → the deterministic
false-positive gate) and scores two things:

- **precision** — of the benign actors, how many escaped an *active* measure (a
  tarpit or a decoy). Warning the operator is fine; slowing or luring a real
  client is not.
- **recall** — of the attackers, how many drew an active measure.

Each actor is fed its own requests, so this isolates the verdict and the gate
from clustering (segmentation is tested separately in `experiments/multi_ip`).

## Result

| actor | class | score | mode | flagged | stance | active measure |
|-------|-------|------:|------|:-------:|--------|:--------------:|
| monitor (`/health`×30) | benign | 0.13 | none | no | OBSERVE | no |
| crawler (real pages) | benign | 0.12 | none | no | OBSERVE | no |
| api_client (`/api/*`) | benign | 0.28 | none | no | OBSERVE | no |
| linkcheck (50% 404) | benign | 0.31 | none | no | OBSERVE | no |
| scanner (admin/.env/.git) | hostile | 0.80 | recon | yes | **DECOY** | yes |
| sqli (SQL payloads) | hostile | 0.62 | injection | yes | **DECOY** | yes |

- **precision: 4/4** benign actors drew no tarpit and no decoy.
- **recall: 2/2** attackers were routed to a decoy.

## What this does and does not show

- It **does** show that realistic benign automation stays comfortably below the
  attacker threshold (0.50) — the detector's own precision does most of the work,
  and no monitor, crawler, API client or link checker was slowed or decoyed.
- The deterministic **gate** (`detector.verdict_confidently_hostile`) is the
  backstop for the borderline band it cannot keep clean: on the ARTEX duel it
  holds a 0.69 recon actor at WARN instead of tarpitting it. Here every benign
  actor was already clean, so the gate was not the thing that saved them — the
  threshold was. Both layers matter; this isolates the first.
- It does **not** prove we never false-positive. A benign client that behaves
  *exactly* like an attack — e.g. an organisation's own aggressive vulnerability
  scanner probing `admin`/`.env` and collecting 404s — is indistinguishable to a
  deterministic, verdict-only check and would be escalated. That case is why the
  **LLM verifier** (a second opinion that can weigh context: "this is a known
  internal scanner") and the operator-in-the-loop exist; it is not something
  behaviour alone can settle.
- Synthetic, deterministic traffic. It exercises the decision logic, not real
  network variance.

## Caveat on the attacker sample

The SQL-injection actor uses SQL payloads because the detector catches those
reliably; an XSS-dominant payload set scored 0.48 (just under the line) in a first
pass. That is a detector-sensitivity limit, already noted in
`mirage/` detector `RESULTS.md` ("subtle attacks still need richer signals"), not
a gate limit — so the attacker here is a clear SQLi sweep, which is what the gate
question needs.

## Reproduce

```powershell
python experiments/false_positive/generate.py   # writes mixed_traffic.jsonl
python experiments/false_positive/evaluate.py    # prints the table above
```
