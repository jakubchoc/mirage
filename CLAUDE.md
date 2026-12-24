# MIRAGE — working conventions

Open-source, self-hosted autonomous blue-team defender. Blue sibling of ARTEX.
This is a **public repo, not a product**. Full concept in `CONCEPT.md`.

## Language
**Everything committed to this repo is in English** — code, comments, docs,
`.md` notes, commit messages, variable/function names. (Conversation with the
user may be Czech, but nothing Czech goes into the repo.)

## Current phase
De-risk done (`experiments/layer0/`, Gates 0-9): the behavioral fingerprint is
stable and separable, the unlabeled pipeline works, and it survives a real
Cloudflare edge. First product code now lives in **`mirage/`** — the running
detection spine (pillar 1 made runnable): ingest a live log → cluster by
behavior → explained verdict → live console. `connectors.py` reads a real
server's access log into the same record stream — a universal intake in three
layers: read from a file **or stdin** (`-`, so any log shipper is the source);
**auto-detect** the format (`--format auto`, the default) across nginx/clf/caddy/
traefik/json/jsonl; and an escape hatch (`--fields path=…,status=…,ip=…,ts=…`,
dotted for nested) for a log whose field names nothing knows. `mirage connect
<log>` previews what it parses before you watch. For live interleaved traffic it
groups candidate sessions by client IP before the behavioral segmenter runs
within each (the IP only GROUPS; the verdict still reads behavior). Wired into
`watch`/`scan` via `--format`/`--fields`/`--group-by`; the lab stays native JSONL. Deception (pillar 2, designed in
`docs/deception.md`) has begun: `appmodel.py` learns the defended app, and
`decoy.py` mints an app-native, per-install-keyed decoy per flagged actor, and
`mimicry.py` fills it with believable content — LLM-generated when a backend is
configured (`llm.py`: any OpenAI-compatible endpoint, or the Claude Messages API
for `api.anthropic.com` / `MIRAGE_LLM_API=anthropic`, via `MIRAGE_LLM_BASE` +
`MIRAGE_LLM_MODEL`; a local LM Studio/Ollama needs no key and no network exit),
deterministic otherwise. `tripwire.py` catches a touch on a decoy as a
zero-false-positive, attribution-tiered signal. `response.py` turns a verdict
into a graded directive — warn the operator, slow the attacker, route him to a
decoy — every rung an act of our own server, never anything on the attacker's
machine. `approval.py` is the supervised-autonomy gate (the blue mirror of
ARTEX's ask_operator): with `MIRAGE_APPROVAL=supervised` a consequential rung
(slow/decoy) is held at WARN — the attacker sees no change — until the operator
approves it from the console (Approve/Decline, localhost only); `auto` (default)
keeps the old autonomy. An approval is keyed on the attacker's address (not the
positional actor label), covers every stance up to the one approved, and lapses
after a day. `directives.py` + `actuator.py` make SLOW real: `watch` writes an
expiring "slow this client" directive to `~/.mirage/directives.db`, and the edge
(a separate process) holds that client's requests — only for single-address
sessions, only until ten minutes past the last hostile request, never for an
address that also shows normal traffic. The edge slows nobody until
`MIRAGE_TRUSTED_PROXIES` says who may set `CF-Connecting-IP` (`none` = clients
connect directly). `closures.py` + `paths.py` close a path: `mirage close <path>`
(the operator's lever) issues
an expiring `block_path`/`block_subtree` directive and the edge answers that
path 503 for everyone, under every spelling a router might accept
(`paths.interpretations`) and touching nothing else — at most an hour, at most 16
at once, never the root, no trust declaration needed. The console lists closures
(enforced or not, what they turned away) with a guarded Reopen / Reopen all.
Anything that is not the operator asks through `Closures.request()`: it closes
only in the autonomous mode, otherwise it files a proposal the operator turns on
(Close it) or dismisses in the console — the console can close only a proposed
path, by its id. A path the operator reopened or dismissed is not closed again by
an agent for a day. Every closure, proposal and reopening is announced
(`closures.Announcer`, reading the store, so no writer can skip it). What calls
`request()` today is `holes.HoleWatch` (below) and `mirage close --propose`; no
per-attacker model agent does yet.
A closure has two reaches: for everyone, or only for one attacker
(`close --attacker <address>`, `block_client_path`/`block_client_subtree`
directives, one per address, grouped by a tag) — every address of his is refused
and everyone else keeps using the path. `attribution.py` decides which addresses
are his (a single-address flagged session; another flagged session within the
actor-recognition bar, compared on requests the edge did not shape; any flagged
address going after the same closed path) and `watch` widens the closure to them
every two seconds, announced each time; never an address that also shows normal
traffic, never from a multi-address session or a decoy touch. It needs
`MIRAGE_TRUSTED_PROXIES` and `--group-by ip`, like slowing. In the autonomous
mode an agent may close only to the attacker by itself; for everyone it still
proposes unless `MIRAGE_AGENT_CLOSES=everyone`.
`answers.py` is what MIRAGE keeps of the app's responses: the edge logs each
one's size, time and the names of tell-tale patterns in its body (`bytes`, `ms`,
`signs` — `sql_error`, `stack_trace`, …) and **never the body**; `watch` reads
them back validated (`Request.answer`) and the Vulnerabilities page shows them.
A sign is a hint an attacker can forge through an app that echoes input; the edge
marks one whose text was in the request itself (`echo`) and keeps it.
`holes.py` reads those answers for a hole an attacker found: a request from a
flagged attacker's address answered with `sql_error`, `file_content`,
`secret_material` or `command_output` is confirmed unless the sign is an echo or
visitors get it too; a bare stack trace, or a payload answered with far more than
the path sends visitors, is only suspected (a doubt lowers a finding, never hides
it). `HoleWatch.poll` runs in `watch` every two seconds and asks through
`Closures.request()`: confirmed + fresh + nameable address closes the path to the
attacker in the autonomous mode and is a proposal otherwise; everything else is
`certain=False`, a proposal in every mode. It never closes for everyone by
itself. Ownership goes by address, not session (an attacker's calm stretches are
his). `skeptic.py` is the second look every finding gets before it is acted on:
`by_rule` (always) asks whether the answer follows his input — his ordinary
requests or visitors getting it too means not upheld — and, when a model may
speak (advisor/autonomous), the verifier's model (`MIRAGE_VERIFIER_*`) argues
the innocent case. The model can only take away (`upheld = rule and model`); no
answer leaves the rule's check standing; its prompt is counts and fixed names,
never a path or payload. `Skeptic.look` never blocks (worker threads, verdicts
and fixes on separate lines; pending for at most `MIRAGE_SECOND_LOOK_WAIT`
seconds, default 20, during which the autonomous mode does not act; after that
the rule decides, and a model's doubt that arrives after the closure is announced
but does not reopen the path). The reviewer's prompt is a rubric of innocent
explanations and what each predicts — see `experiments/second_look/RESULTS.md`
for why (a real local model is slow, and doubted everything without it). The same step
has the main model write the fix for the Vulnerabilities page (route/parameter
names only when visitors use them too; labelled, escaped, decides nothing). The
per-attacker model agent is not built yet.
`mode.py` is the one switch (`MIRAGE_MODE`, and three buttons in the console,
remembered in `directives.db`): `deterministic` (rules only, no model asked, the
rule slows by itself), `advisor` (model advises; slow/decoy/close wait for the
operator's button), `autonomous` (model drives, an agent may close; needs a
model). A fresh `watch` starts in Advisor when a model is configured and
Deterministic otherwise; `MIRAGE_AUTONOMY`/`MIRAGE_APPROVAL` are legacy inputs to
that choice. `models.py` is which model does which job: models are DEFINED only
by the environment of `watch` (`MIRAGE_LLM_*` = "main", `MIRAGE_VERIFIER_*` =
"verifier", `MIRAGE_MODEL_<NAME>_BASE/_MODEL/_KEY` = more) and ASSIGNED on the
console's `/models` page to five jobs (analyst, verifier, second_look, fix,
decoy) by name — the console takes no address and no key and shows only an
address's host; an assignment is announced, remembered in `directives.db` as a
name, and applied at once via `_assign_models` (only the changed job is reset).
In the deterministic mode `watch` asks no model for any job. `spend.py` is the
ceiling on what the models may cost: every model handed to a job is behind one
`Meter` (`Assignments.model_for` returns it wrapped) that counts questions and
tokens per job for the `/models` page and refuses past
`MIRAGE_MODEL_CALLS_PER_HOUR` (200) / `MIRAGE_MODEL_TOKENS_PER_HOUR` (500000) —
the job gets None, the rules decide, the limit is announced, and the last quarter
of an hour's questions is kept for the second look. **What a prompt may contain
is a rule**: numbers and words from MIRAGE's own fixed lists, never a path, an
address, a user agent, a decoy's location or its token (the fix writer's route
and parameter names, when visitors use them too, are the one exception) —
`tests/test_model_prompts.py` enforces it; keep it so when adding a job. The edge
asks no model and is not given the key. The console's `/vulnerabilities` page lists closed, proposed and
earlier paths with how each was found and a rule-based fix
(`knowledge.remediation_for`). Where MIRAGE sits (Cloudflare → nginx → edge →
app), the modes and the reversibility promises are in `docs/architecture.md`.
`MIRAGE_AUTONOMY` is the other half of the older gear selector:
`advise` (default) lets the deterministic rule decide and the analyst only
annotate; `autonomous` lets the analyst's stance (`Analyst.suggested_stance`)
drive the response — still behind the same safety floor
(`verdict_confidently_hostile`), so the brain can de-escalate but never escalate
past a confidently-hostile verdict. `trap.py` serves the decoy surface and catches a real bite. `notify.py` alerts
the operator the moment the responder acts (stance ≥ warn) — always to the
terminal, and to a webhook when `MIRAGE_NOTIFY_WEBHOOK` is set (Slack/Discord/
custom) — out-of-band on the warm thread, deduped per source+stance, a failing
webhook never raised. The
autonomous brain (pillar 3) has begun: `brain.py` is the defensive analyst —
given an assembled incident it writes a grounded, advisory assessment (what the
actor is doing, its intent, a recommended move), LLM-written when configured and
a deterministic heuristic otherwise, cached per actor and computed out-of-band so
it is never in the request path. `verifier.py` is the false-positive gate — a
second, skeptical pass that argues the benign case and upholds a flag only when
no innocent account survives (the defensive mirror of ARTEX's adversarial
confirm), run out-of-band and optionally on a different model
(`MIRAGE_VERIFIER_*`), surfaced in the console as a chip + a reasoning step.

## Running the experiments
They run in **Kali (WSL) on localhost**, so every actor shares IP 127.0.0.1 and
is separated purely by behavior. Invoke via PowerShell (Git Bash mangles the
`/mnt/c` path; WSL calls are reliable from PowerShell):

```powershell
wsl -d kali-linux -- bash /mnt/c/Users/jakub/Documents/git/mirage/experiments/layer0/run.sh
wsl -d kali-linux -- bash -lc "cd /mnt/c/Users/jakub/Documents/git/mirage/experiments/layer0 && python3 analyze.py"
```

## Running MIRAGE (the detection spine)
Stdlib only, no install. **Run it on Windows directly** — the package needs no
Kali/WSL (that is only for the `experiments/layer0` capture lab and ARTEX).
Running on Windows also reaches a local LM Studio/Ollama on `127.0.0.1` with no
WSL networking detour. Run from the repo root so the `mirage` package is on path:

```powershell
# follow a live log and serve the console on localhost
python -m mirage watch <logfile> --port 8600

# point it at a real nginx/caddy access log, grouping interleaved visitors by IP
python -m mirage watch /var/log/nginx/access.log --format nginx --group-by ip

# classify a finished log once, write an HTML report
python -m mirage scan <logfile> report.html

# render a portable incident report (Markdown) per flagged actor, for handoff
python -m mirage report <logfile> report.md

# mint a keyed decoy per flagged actor (learn -> detect -> mint)
python -m mirage decoy <logfile>

# recognize returning actors across time, remember new ones
python -m mirage remember <logfile>

# decide the graded response per actor (warn -> slow -> decoy)
python -m mirage respond <logfile>

# serve the decoy surface + console together, catch a real bite (delivery)
python -m mirage trap <logfile> --port 8600 --trap-port 8601

# mint a per-install-keyed recon watermark per session; link exploit -> recon
python -m mirage watermark <logfile>

# embed an invisible beacon an autonomous AI agent follows (marks itself)
python -m mirage agentbait <logfile>

# sit in front of the real app, weaving marks into its own responses (the edge seam)
python -m mirage edge --upstream <app-url> --log requests.jsonl

# ...and let it carry out the console's slow decisions (local lab: 127.0.0.1 may
# speak for clients, so CF-Connecting-IP can stand in for distinct visitors)
python -m mirage edge --upstream <app-url> --log requests.jsonl --trusted-proxies 127.0.0.1
python -m mirage watch requests.jsonl --group-by ip

# close a path at the edge for everyone until the app is fixed (expires on its own)
python -m mirage close /api/orders --minutes 30 --reason "SQL injection in ?id"
python -m mirage closures --history
python -m mirage reopen /api/orders
python -m mirage close /api/orders --propose     # file a proposal for the console; closes nothing
python -m mirage close /api/orders --attacker 203.0.113.9   # only for that attacker (all his addresses); others unaffected
python -m mirage reopen --all

# list the holes attackers found in an edge log (requests the app visibly acted on)
python -m mirage holes requests.jsonl --group-by ip

# build a tamper-evident forensic package (hash-chained facts + HMAC signature) per actor
python -m mirage evidence <logfile>
```

Unit tests (stdlib `unittest`, no pip) live in `tests/`; run `python -m unittest
discover -s tests` from the repo root.

The per-install secret key lives at `~/.mirage/secret.key` (0600), generated on
first use and **never committed** — it is the only secret (`.gitignore`d). Actor
memory persists to **SQLite** at `~/.mirage/actors.db` (stdlib, no server — true
to the simple-install rule). Postgres is deferred until MIRAGE is a real
multi-source deployment; the store is kept swappable so that move is easy.

The console binds `127.0.0.1` (operator's own view, never a public surface — do
not bind `0.0.0.0`). Its POSTs (Approve/Decline, mode switch, Close it/Dismiss, Reopen) are guarded by a Host allowlist,
an Origin check and a per-process token; `MIRAGE_CONSOLE_HOSTS` adds host names.

## Conventions
- **Python: stdlib only** in experiments (no pip) — avoids the Avast HTTPS/SSL
  interception breaking pip/cert checks on this machine.
- Keep experiments reproducible and self-contained; capture raw data to JSONL
  and analyze separately, so a run can be re-analyzed without re-capturing.
- Record findings in `RESULTS.md` next to the experiment, with honest caveats
  (what a result does and does NOT prove).

## Guardrails
- All testing is on our own lab targets (Juice Shop / local target / the user's
  own Pi). Never point attack tooling at third-party systems.
- When using ARTEX as the red adversary, keep attacker and target separated and
  protect fragile services (e.g. Keycloak).
