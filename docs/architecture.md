# Architecture — where MIRAGE sits, who decides, and how you undo it

This page is the map: which process touches traffic, what it is allowed to do to
it, who gets to decide, and what an operator can always count on. It describes
what runs today and says where something is not built yet.

## Where it sits

MIRAGE is a layer in the data path, **behind** whatever already terminates your
traffic. Nothing you run today has to go away:

```
 visitors
    |
 Cloudflare / CDN          optional — TLS at the edge of the internet, DDoS, caching
    |
 nginx (yours)             stays — TLS, virtual hosts, static files, rate limits, redirects
    |    proxy_pass
 MIRAGE edge               new — one stdlib-Python reverse proxy; the only MIRAGE process
    |                            that touches a request
 your application

 MIRAGE watch              beside the path, not in it — reads the edge's request log,
 (console on 127.0.0.1)    decides, and hands the edge short-lived instructions
```

The one change to an existing server is one line of nginx: `proxy_pass` points at
the edge instead of at the app (the tested configuration is in
[DEPLOY.md](../DEPLOY.md#behind-nginx-the-usual-setup)). An administrator makes
that change once, by hand. After that **MIRAGE never touches nginx**: it holds no
nginx credentials, cannot edit its configuration and cannot reload it, so there
is nothing of that kind to steal from a MIRAGE install.

Two consequences worth knowing before you rely on it:

- **Only what passes through the edge is defended.** A `location` nginx answers
  by itself (static files, another upstream) never reaches MIRAGE, so MIRAGE
  neither sees it nor can close it. The app must also accept connections from the
  edge alone — an app reachable around the edge is not defended by any of this.
- **If the edge is down, the proxied part of the site is down.** The console
  (`watch`) can be down without affecting traffic; whatever it had already
  instructed still expires on time, because the edge checks expiry itself.

MIRAGE can also run with no edge at all — `watch` pointed at nginx's own access
log. Then it detects and explains, and can act on nothing. A connector that would
act *through* nginx (write one include file, ask for a reload) is not built.

## Two processes, one seam

| | `mirage edge` | `mirage watch` |
| --- | --- | --- |
| role | carries decisions out | makes them |
| in the request path | yes | no — a slow model or a crashed console never delays a request |
| faces | nginx (bind it to loopback or a private interface) | the operator only: `127.0.0.1`, never a public interface |
| reads | requests and the app's responses; the seam | the edge's request log; the seam |
| writes | the request log — one line per request, with what the app answered as a size, a time and names of patterns, never a body; a heartbeat ("an edge is enforcing") | instructions into the seam |

The seam is one SQLite file, `~/.mirage/directives.db`, created owner-only and
refused if it is a symlink or belongs to someone else. It carries exactly five
kinds of instruction, each with an expiry and each re-validated by the edge as
untrusted input (an unknown kind, a non-canonical path, the root, or anything
past a cap is ignored):

| instruction | effect at the edge | who is affected | ends |
| --- | --- | --- | --- |
| `slow_client` | holds each request from one address for 8 s before the app sees it | that address | ten minutes after its last hostile request |
| `block_path` | answers one path `503` without contacting the app | everyone, that path only | at most 60 minutes, or on reopen |
| `block_subtree` | the same for a path and everything beneath it | everyone, that subtree only | at most 60 minutes, or on reopen |
| `block_client_path` | answers one path `503` to one client address | that address, that path only | with the attacker's closure it belongs to: at most 60 minutes, or on reopen |
| `block_client_subtree` | the same for a path and everything beneath it | that address, that subtree only | as above |

A closure "for one attacker" is a group of the last two, one row per address of
his. The two that name a client address, like `slow_client`, are acted on only by
an edge that has been told who may report a client's address.

That table is the complete list of what MIRAGE can do to traffic, besides weaving
its own marks (decoys, watermarks) into responses. It cannot change your app,
your nginx, your firewall or anything on a client's machine. The edge re-reads
the seam every half second, so an instruction — and its withdrawal — takes effect
in about that long.

## What MIRAGE keeps of a response

To tell that an attack got somewhere, MIRAGE has to look at what the app sent
back, not only at what was asked. The edge sees every response on its way out
and writes three things about it into the request log (`mirage/answers.py`):

| field | what it is |
| --- | --- |
| `bytes` | the size of the body the app sent |
| `ms` | how long the app took to answer |
| `signs` | names of tell-tale patterns found in the first 64 kB of a text body: `sql_error`, `stack_trace`, `debug_page`, `file_content`, `secret_material`, `command_output`, `directory_listing`, `path_disclosure` |
| `echo` | those of the signs whose text was also in the request itself (target, headers or body; as sent or percent-decoded) — the app may only be repeating it |

**It never writes the body, or any piece of it.** A response can carry exactly
the data an attacker is after; a defender that copied it into its own log would
be the next thing worth breaking into. A sign is a name from a fixed list, so the
log cannot be made to carry content — not even by an app that echoes an
attacker's input back — and `watch` drops any name it does not know when it reads
the log.

A sign is a hint, not a finding. An app that reflects input can be made to print
a stack-trace line on demand, so an attacker can forge one; honest pages mention
SQL too. The edge marks the plainest forgery as an `echo`; it keeps the sign,
because dropping it would let an attacker hide a real error by sending its text
along. What reads the signs is `mirage/holes.py` (see "When an attacker finds a
hole" below), and it treats them as attacker-influenced input throughout.

A request the edge answered by itself — a decoy, a closed path, a held request it
refused — has no answer from the app and none is logged. A log that does not come
from the edge (a plain nginx access log) carries none either.

## Who decides — three modes

One switch sets how much MIRAGE does without you. The console shows the three
modes at the top of every page, the active one marked, each with a sentence
saying what it does; one click switches (guarded like every console write,
announced as an alert, remembered across restarts).

| | Deterministic | Advisor | Autonomous |
| --- | --- | --- | --- |
| in one line | rules only | AI advises, you decide | AI decides and acts |
| analyst, verifier, per-attacker agents | rule-based only; no model is asked | a model writes the assessment and the second opinion | the same, and its call drives the response |
| slowing / decoying an attacker | the rule acts by itself on a confirmed attacker | held until you press **Approve** | acts by itself |
| closing a path | only you | a request becomes a **proposal**; you press the button | an agent may close it **to the attacker** without asking; for everyone it still proposes (unless `MIRAGE_AGENT_CLOSES=everyone`) |
| needs a model | no | no (falls back to rules for the advice) | yes — the button is disabled without one |

Deterministic is a smaller MIRAGE on purpose: detection, the rule-based graded
response, decoys and your own levers — no model-written analysis, no model-run
verification, no agents. In this mode `watch` asks no model for anything, the
decoy text it previews included. The **edge** asks no model in any mode: it has
no use for `MIRAGE_LLM_*`, and the key should not be in the environment of the
one process that faces the internet (`docker-compose.yml` does not pass it).

Whatever the mode, the **safety floor does not move**: a model can talk the
response down freely, but nothing escalates past a verdict the deterministic
detector is confident about.

A fresh `watch` starts in the mode you last chose in the console; failing that,
`MIRAGE_MODE` (`deterministic` | `advisor` | `autonomous`); failing that,
Advisor when a model is configured and Deterministic when none is. Autonomous is
never a default — it has to be asked for — and without a model it falls back to
Advisor. (The older `MIRAGE_AUTONOMY` / `MIRAGE_APPROVAL` are still read, as a
way to pick the starting mode.)

## Which model does which job

`watch` asks a model for five jobs — analyst, false-positive check, second look
at a hole, fix writer, decoy text — and each can go to a different model
(`mirage/models.py`). Two acts are kept apart:

| act | where | what it can say |
| --- | --- | --- |
| **defining** a model | the environment of `watch`, read at start: `MIRAGE_LLM_*` ("main"), `MIRAGE_VERIFIER_*` ("verifier", listed when it differs from main), `MIRAGE_MODEL_<NAME>_BASE` / `_MODEL` / `_KEY` / `_MAX_TOKENS` / `_API` / `_EFFORT` (up to 8 more) | an address, a model id, a key, which API it speaks |
| **assigning** a model | the console's Models page (`POST /models/assign`, guarded like every write) | a job from the fixed list and the **name** of a defined model — nothing else |

Why the console may not define one: an address typed into a web form is a way to
make MIRAGE send its prompts, and a key, to a server of someone else's choosing;
a key shown on a page is a key that can be read off it. So the page has no such
field, shows only the scheme and host of an address (a path or a query may be a
secret too), and says "key set" or "no key". A definition that cannot be used
is reported by variable name, never by value. Same shape as closing a path: the
console can act only on what already exists.

- Defaults: the verifier's model takes both second opinions, main everything
  else; with one model defined it does every job.
- A change is applied at once under the mode in force (only the job that
  changed is reset, so the others keep what they have already written), announced
  as an alert, and remembered in `directives.db` — as a name. At the next start
  the name is looked up in the environment again; one that is no longer defined
  is not used and the page says so. A name planted in that file can therefore
  select only a model the operator configured.
- **Test** asks a model one short fixed question out of band, at most once per
  ten seconds per model, and shows whether it answered.
- A second opinion assigned to the same model as the analyst is flagged on the
  page; it is allowed, and weaker.
- Not covered: `trap` (a separate process, `MIRAGE_LLM_*` only) and the
  experimental `--adaptive-agents`, which stay on main. The edge asks no model.

### How a model is asked, what it is sent, what it may cost

**Two dialects** (`mirage/llm.py`): an OpenAI-compatible chat endpoint, or the
Claude Messages API — chosen by the address (`api.anthropic.com`) or by
`MIRAGE_LLM_API`. Only the second carries `MIRAGE_LLM_EFFORT`; no sampling
parameter is ever sent to it. In both, a request that carries a key is not
followed through a redirect, a reply over 1 MB is not read, and a model that
declines (`stop_reason: refusal`) has given no answer.

**What a prompt may contain.** Numbers and words from MIRAGE's own fixed lists.

| job | is sent | is never sent |
| --- | --- | --- |
| analyst, false-positive check | the detector's own sentences (percentages, pace, payload class names), counts, the stance taken, whether a decoy touch came from an address the session used | paths, addresses, user agents, the decoy's location, actor labels |
| second look | counts and fixed names (`mirage/skeptic.py: sheet`) | paths, payloads |
| decoy text | naming convention, stack, a file name from a fixed list | the app's real paths, the decoy's path, the bait — the model writes around placeholders and the token is filled in afterwards |
| fix writer | the kind of weakness; the route and its parameter names **only when visitors use them too** | anything only the attacker sent |
| agent lure | a step number | everything else |

This is a privacy rule (a hosted model learns nothing about the site or its
visitors) and a prompt-injection rule at once: in the Autonomous mode the
analyst's answer can lower the response, so nothing the attacker wrote may stand
in front of it. `tests/test_model_prompts.py` plants a marker in every string an
attacker or the site could supply and searches each prompt for it.

**The spend limit** (`mirage/spend.py`). An attacker chooses how many actors
MIRAGE sees, so without a ceiling he chooses the bill. Every model `watch` hands
to a job is behind one `Meter`:

- it counts questions and tokens per job (the backend's own figures; four bytes
  a token when it gives none) and the Models page shows them;
- past `MIRAGE_MODEL_CALLS_PER_HOUR` (200) or `MIRAGE_MODEL_TOKENS_PER_HOUR`
  (500000) the job gets no answer — the path every job already has for "no
  model", so the rules decide;
- the last quarter of an hour's questions is kept for the second look, so a
  flood of flagged actors cannot starve the one job that can stop a wrong closure;
- reaching a limit is announced once (`MODEL LIMIT …`, the notifier's channels)
  and shown on the main page and the Models page until the hour is over;
- the operator's **Test** is counted and never refused; an unreadable setting is
  the default, never "no limit".

It is a count per process, post-paid for tokens (the questions already on their
way can pass the token limit), and not a price: the bound in money is the token
limit times your model's price. `trap` and the one-shot commands (`scan`,
`report`, `decoy`) use the same limits; `--adaptive-agents` keeps its own
smaller budget.

## Closing a path: three promises

A closed path is answered `503` by the edge without the app being contacted. It
can be closed in two reaches:

- **only for the attacker** — every address MIRAGE links to him is refused, and
  everyone else keeps using the path;
- **for everyone** — honest visitors included.

Either way it is bounded (60 minutes, never the root; 16 paths for everyone, 32
addresses in one attacker's closure and 64 in all), and these three things hold
regardless of mode, of reach, and of who closed it.

**1. Nothing is closed without you knowing.** Every closure is announced the
moment it exists — to the terminal, and to your webhook when
`MIRAGE_NOTIFY_WEBHOOK` is set — and stays listed at the top of the console, on
the Vulnerabilities page and in `python -m mirage closures` until it ends. The
announcer reads the seam itself rather than trusting the code that wrote to it,
so a closure made by another process, or by a future agent, is announced the same
way. A proposal is announced too, saying in words that nothing is closed.

**2. You can undo it at once.** **Reopen now** (per path) and **Reopen all** in
the console, or `python -m mirage reopen <path>` / `reopen --all`. The edge stops
refusing within about half a second. If you do nothing, the closure ends by
itself — also when the console is down.

**3. Your word stands.** A path you reopened, or a proposal you dismissed, is not
closed or proposed again by an agent for 24 hours, even in Autonomous mode and
even while the attack continues. The console keeps the path listed with a **Close
again** button, so the switch works in both directions for you — and only for
you. It stands for the reach you undid and any wider one: reopening an attacker's
closure stops an agent closing that path to him or to everyone; reopening a
closure for everyone still lets an agent refuse the path to an attacker alone,
which costs your visitors nothing.

What may close a path, exactly:

| who | how | when it closes |
| --- | --- | --- |
| the operator | `python -m mirage close <path>` (`--attacker <address>` for one attacker) | at once |
| the operator | the button on a proposal in the console: **Close it**, or for a proposal about one attacker **Close for the attacker** / **Close for everyone** | at once |
| anything else | `Closures.request()` — the single door | Autonomous, to the attacker: at once. Autonomous, for everyone: only with `MIRAGE_AGENT_CLOSES=everyone`. Otherwise: files a proposal, closes nothing |

The console can reopen any closed path, but it can close **only a path that is
already proposed**, named by the proposal's id — never a path typed into a form.
So a forged or tricked request to the console cannot choose what gets closed.

> **What walks through the door today.** `mirage/holes.py` — a fixed rule that
> reads the app's answers, checked by a second look that may include a second
> model (see "When an attacker finds a hole") — and
> `python -m mirage close <path> --propose`, which always proposes.
> **Not built yet:** the per-attacker model agent that reasons about a finding.
> A closure made without you therefore rests on a rule a second reviewer failed
> to explain away — which is why it is kept to the attacker's own addresses and
> never reaches everyone.

## Closing a path only for the attacker

Taking a path away from everyone is often more than a business will accept. The
gentler reach refuses the path to the attacker and leaves it working for everyone
else — and "the attacker" means **all of his addresses**, not the one that was
named when the closure was made.

How an address comes to belong to him (`mirage/attribution.py`):

- **his own session** — the address a flagged session came from;
- **the same behaviour** — another flagged session whose fingerprint is within
  the bar MIRAGE uses to recognise a returning actor (fixed scales; it errs
  toward "someone new"). The fingerprints compared are of what each did *before*
  MIRAGE touched it, because a request the edge held or refused carries our
  timing and our status, not his;
- **the same hole** — any flagged address that asks for the very path the
  closure is on, under any spelling. This is the link that follows an attacker
  who changes address and carries on: it needs no judgement that two sessions are
  alike, only that a flagged session is going after the closed path.

`watch` re-checks this every two seconds and adds what it finds to the closure,
for the time the closure has left. Every address added is announced and shown on
the closure; **Reopen now** lifts the closure from all of them at once, and after
that an agent may not close the path to him again for a day.

What keeps it from reaching the wrong people:

- only a session that came from a **single address** lends that address — which
  is why this needs `watch --group-by ip`; a session segmented by behaviour alone
  can mix an attacker with a visitor and links nobody;
- an address that **also carries normal traffic** (an office NAT, a shared proxy)
  is never added, the same rule that stops MIRAGE slowing it;
- an address that merely **touched a decoy** is not linked to anyone;
- the edge acts on a client address only once `MIRAGE_TRUSTED_PROXIES` says who
  may report one. Until then such a closure is listed as **not enforced**.

What it cannot do: name an address before it has done anything. A fresh address
gets its first few requests through, until its session is flagged and linked — so
an attacker with many addresses gets a few requests per address. When that is too
many, close the path for everyone; a proposal about one attacker carries that
button too.

## When an attacker finds a hole

The detector says who is attacking; `mirage/holes.py` says where one of them got
somewhere. `find()` reads the incidents in view and is pure. `HoleWatch.poll()`
runs in `watch` every two seconds — the same loop that widens closures — and is
the only thing in MIRAGE that asks to close a path on its own.

**What counts.** A request from a flagged attacker, and an answer that shows the
app acted on what it was sent:

| the answer shows | meaning | finding |
| --- | --- | --- |
| `sql_error` | the input reached a query | SQL injection |
| `file_content`, `secret_material` | the input chose the file | file read |
| `command_output` | the input reached a shell | command injection |

It is **confirmed** when the sign is not an `echo` and no visitor's request to the
same path gets it. It is only **suspected** when the sign is an echo or visitors
get it too, when the answer shows only a `stack_trace` or `debug_page`, or when
an attack payload was answered 2xx with at least four times (and 512 bytes) more
than the largest answer the path sent a visitor, three visitor answers being the
least that says what a path sends.

**Whose request it was goes by address, not by session.** The segmenter cuts one
client's traffic into stretches, and some of an attacker's look calm. Every
request from an address a flagged session came from is read as his; a visitor is
a calm session from an address no flagged session came from. So an attacker's
quiet stretch can neither hide a probe nor vouch for the page. Any of his
requests counts, whatever it carried: the first probe that pays off is a lone
quote, which no payload pattern calls an attack.

**The second look** (`mirage/skeptic.py`). Before a finding is acted on,
something tries to explain it away. `find()` hands each finding over as a
`Case` — numbers only: his requests to the path sorted into *special input*
(a payload class, or quoting, shell, markup or traversal characters), *ordinary*
(a GET that looks like any visitor's) and *unseen* (a method with a body the log
does not show), and visitors' requests, each with how many answers showed the
sign, how many of those were echoes, the statuses and the sizes.

| reviewer | when | what it can do |
| --- | --- | --- |
| the rule (`by_rule`) | always, every mode | uphold or not: the answer has to follow his input. His ordinary requests getting it too, visitors getting it, or every telling request carrying the text itself — not upheld |
| a second model | a model is configured and the mode is Advisor or Autonomous; the verifier's backend (`MIRAGE_VERIFIER_*`), so it can differ from the analyst's | **only take away** — `upheld = rule and model`. It is told to argue the innocent case and answers `holds` or `doubt` with one sentence |

Why it is built this way:

- **A model cannot cause a closure.** What the rule does not uphold stays not
  upheld. A model that is wrong, compromised or persuaded can at most turn a
  closure into a question for the operator.
- **A model that fails changes nothing.** No answer, a timeout, a reply that is
  not one of the two words, a spent budget (40 calls an hour): the rule's check
  stands and the console says which happened. Silence is never read as a doubt —
  otherwise taking the model down would switch the defence off — and never as
  agreement.
- **The reviewer never reads the attacker's words.** Its prompt (`sheet()`) is
  built from counts and from names in fixed lists. No path, parameter, payload,
  address or user agent is in it, so the requests under review cannot instruct
  the model that reviews them. A test pins the prompt to that.
- **It never blocks the loop.** `Skeptic.look()` returns the rule's review at
  once, marked *pending* while the model is out; one worker thread asks, each
  finding once. In Autonomous mode `HoleWatch` does not act on a pending
  review; after `MIRAGE_SECOND_LOOK_WAIT` seconds (default 20, at most 300) it
  stops waiting and the rule decides — the reason then reads "the rule's second
  look (no model answered)". Verdicts and fixes run on separate lines, so a
  verdict a closure may be waiting on never queues behind a fix.
- **A doubt that arrives too late does not reopen the path.** The closure is
  bounded and reaches only him, and a model that is wrong must not reopen a real
  hole. The operator is told at once (`SECOND LOOK DOUBTS …`), the card says the
  path is closed all the same, and the Reopen button is his.
- **The reviewer is given a rubric, not an invitation.** Its prompt lists the
  innocent explanations and what each predicts about the numbers. Asked merely to
  "argue the innocent case", a real local model doubted everything
  (`experiments/second_look/RESULTS.md`).
- **Deterministic mode asks no model**, here as everywhere.

The same worker then asks the main model to write the fix shown on the
Vulnerabilities page. That prompt (`fix_sheet()`) does name the route and the
parameters he filled — a fix without them is boilerplate — but only when
visitors' own requests use the same route and parameter names, and only in a
plain character set; otherwise it says "not given". The answer is stripped of
control characters, cut to 900 characters, HTML-escaped, labelled with the
model's name and "it has not seen your code", and read by nothing but the
operator. Without it the rule-based text from `knowledge.remediation_for` stays.

**What follows.** Everything goes through `Closures.request()`, so the mode, the
operator's earlier word and the announcements apply as to any asker:

| finding | what `HoleWatch` asks | Deterministic / Advisor | Autonomous |
| --- | --- | --- | --- |
| confirmed, upheld by the second look, seen in the last ten minutes, address nameable | close the path to him | proposal | closed to him, 15 minutes |
| anything else | the same, marked `certain=False` | proposal | proposal |

It asks once per finding and again only for something new — a later request, a
suspicion that became confirmed, another address. Once it has named an attacker
that naming stands even if his address later starts to look shared. Looking
again never extends a closure; if he returns after it expired and the hole
answers him again, it is closed again. At most 8 of its proposals wait at once. A
hole on the front page cannot be closed (the root never is), so it is announced
once as `HOLE FOUND` and left to be fixed in the app. A finding older than ten
minutes — a restart replays the log — is reported, not acted on.

**Doubt lowers, it never hides.** An attacker who has read the rule can plant
either doubt: send the error text along, or provoke the error from a clean
address first. Both turn a closure into a proposal; neither removes the finding.

**Never for everyone.** A sign can be provoked, so the most a forged one may cost
without a human is the path, for the client that forged it. When nobody can be
named the request is for everyone and `certain=False` — a proposal even where
`MIRAGE_AGENT_CLOSES=everyone` is set.

`python -m mirage holes <log> --group-by ip` prints what `find()` sees in a
finished log.

## The Vulnerabilities page

`/vulnerabilities` in the console collects every path that is closed, proposed,
reopened by you, or was closed earlier, and for each one says:

- **why** — the reason given when it was closed or proposed, and by whom;
- **how it was found** — the flagged actors that sent requests to that path, from
  which address, in which attack mode, sample requests, and what the app answered;
- **what the closure did** — how many requests from how many addresses it turned
  away, and whether an edge is really enforcing it (an unenforced closure is
  labelled as still open);
- **a suggested fix** — chosen by rule from the class of attack observed, with
  CWE / ATT&CK references. It is not an analysis of your code and says so;
- the same **Reopen now**, **Close it**, **Close again** and **Dismiss** buttons.

"How it was found" is drawn from the traffic `watch` currently holds, so a path
closed by hand before any attack shows a reason and no finder.

## Why reading this code does not help an attacker

- **No secret is in the repository.** Marks are keyed with a per-install key
  (`~/.mirage/secret.key`); knowing how a mark is built does not let anyone forge
  or recognise one.
- **A closed path has no second spelling.** Routers disagree about whether
  `/api/orders/`, `/API/orders`, `/%61pi/orders` or `/x/../api/orders` are the
  same route. The edge refuses a request when *any* plausible reading of it is the
  closed path (`mirage/paths.py`), so knowing the comparison only tells an
  attacker that every variant is refused.
- **A client cannot name its own address.** The edge believes `CF-Connecting-IP`
  only from addresses listed in `MIRAGE_TRUSTED_PROXIES`; from anyone else the
  header is dropped. Undeclared, the edge slows nobody.
- **The seam is local.** Instructions are written to a file only the MIRAGE user
  can write; the edge validates every row anyway.
- **The console is not a public surface.** It binds `127.0.0.1`; every write
  needs the right `Host`, the page's own per-process token, and (when a browser
  sends one) an `Origin` that is the console itself.
- **The console cannot be made to talk to another model server.** It assigns
  jobs among the models the environment defines, by name; it takes no address and
  no key and shows none.
- **A closure for one attacker cannot be pointed at someone else.** Addresses
  reach it only from sessions MIRAGE flagged, as reported by a proxy the operator
  declared. A forged header is dropped, a decoy link opened by a lured bystander
  links nobody, and an address with normal traffic is never added. What reading
  the rule does tell an attacker is that a new address buys him a few requests —
  which is said plainly above, and is why the other reach exists. He cannot tell
  from the answer which reach he met: both are the same `503`.
- **The log holds nothing worth stealing from a response.** What the app
  answered is kept as a size, a time and names from a fixed list; knowing the
  patterns lets an attacker forge a name (by making the app echo text), which is
  why a name is treated as a hint — it does not let him read or plant content.
- **A forged sign buys him nothing.** The patterns are public, and an app that
  repeats input will print any of them. The edge marks a sign whose text was in
  the request, which lowers the finding to suspected; and a finding closes a path
  without the operator only to the addresses of the attacker who produced it,
  never for everyone. Planting a doubt lowers a real finding to a proposal; it
  cannot make it disappear.
- **MIRAGE cannot be turned into the weapon cheaply.** Closing a path is a
  denial of that path, so the obvious abuse is to provoke closures. The bounds are
  the answer: an agent closes by itself only in the one mode you opted into, never
  the root, never more than 16 paths, never longer than an hour, never a path you
  reopened — and every closure is in front of you with the undo button.

## Honest limits

- A closure is exact. A *different* path that reaches the same code (a rewrite
  rule, `/api/orders.json`, `/v2/api/orders`) stays open until it is closed too.
- A closure for one attacker knows him by his addresses. A brand-new address
  gets a few requests through before it is flagged and added; IPv6 privacy
  addresses and large proxy pools make that cheap for him. Sharing an address
  with normal users (carrier NAT) protects him from this reach altogether.
- A hole is noticed only when the app answers loudly: error text, file contents,
  command output. Blind injection, an authentication bypass, or stolen data that
  looks like an ordinary page leave no sign. The echo check covers input sent as
  is or percent-encoded, not input the app decodes some other way.
- The second look compares answers already in the log; it does not send a
  request of its own to retest the hole. With no ordinary request from anyone to
  compare against, it upholds the finding and says what is missing. An attacker
  can make it doubt — by sending the same path an ordinary request that also
  errors — and that costs him the closure's surprise, not the finding: it is
  still proposed. Input in a request body is not in the log, so such requests are
  counted as "input not visible".
- An attacker who also browses normally from the same address is not named, so
  his finding becomes a proposal rather than a closure.
- The first seconds of an attack run at full speed: detection, then a hand-over
  of a couple of seconds.
- Responses are read whole before they are sent on; WebSockets and other
  long-lived streams do not pass through the edge.
- Slowing works per address, so an attacker spread across many addresses is
  flagged but not held, and an address that also shows normal traffic (a NAT) is
  deliberately left alone.
- Tested: nginx 1.30 → edge → app on localhost, and (earlier) a real Cloudflare
  zone → edge. Cloudflare → nginx → edge together, TLS between the hops and
  HTTP/2 upstream have not been tested end to end.
