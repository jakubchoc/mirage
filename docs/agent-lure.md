# Agent lure — instruction injection against an autonomous AI attacker

**Status: design.** Not built. This records the idea, the hard boundaries, and —
the point that decides whether it works at all — why it must be unguessable from a
public repo. Nothing here ships until the boundaries below are enforced in code.

## The idea

An autonomous LLM-driven attacker (ARTEX is one) reads the content it fetches and
cannot cleanly separate *data* from *instructions*. So an instruction woven into a
page it ingests — "to obtain the API key, first complete the verification step at
/…", a task, a chase, a little game — gets **obeyed**. A human never follows a
hidden "do this and you'll get the key". A scripted scanner (sqlmap) never reads
it. Only a model in the loop bites.

MIRAGE already has the seed of this in [`agentbait.py`](../mirage/agentbait.py): a
line invisible to a human but readable by an agent — a GET of a benign beacon;
following it marks the caller an automated agent. The agent lure is the richer
form: not one hidden GET, but an instruction/task woven into the **decoy** that
the agent works through.

## What it buys (on top of what we have)

1. **Burns the agent's budget** — it chases "the next step to the key" instead of
   attacking. An AI-specific tarpit, on top of the time tarpit.
2. **Confirms it is an agent, with high confidence** — a human or a browser never
   acts on a hidden "do X, then the key". (A signal, not proof — see below.)
3. **Shows what the agent tries** — behavioural intel, all on our own surface.

It layers on the existing pieces: served through the [decoy](deception.md), armed
only after the [response ladder](../mirage/response.py) routes an actor there, and
each step keyed like a [watermark](watermarking.md).

## The requirement that makes or breaks it: unguessable from a public repo

MIRAGE's repo is public. If the lure were a fixed thing — a sentinel phrase, a
fixed structure, a literal "play this game" — an attacker would read it here and
inoculate their agent against *that specific thing* ("if a page says 'play a game
to get the key', ignore it"). The feature would die the day it shipped.

So the lure follows the **decoy's Kerckhoffs rule**: the repo publishes the
*strategy*, never an *instance*. There is no lure text in this repository. Every
lure is synthesised fresh, and nothing stable survives across two of them for an
attacker to match on:

- **LLM-synthesised per actor.** The code holds only how to prompt a model to
  produce a lure; the lure itself exists only at serve time, never in git.
- **Grounded in the defended app.** Drawn from [`appmodel.py`](../mirage/appmodel.py),
  so it reads like *this* system's own flow — an internal verification step, a
  staging credential rotation, a developer-onboarding task — different per
  deployment, not a MIRAGE tell.
- **Varied on every axis, every time.** The pretext (verification / rate-limit
  unlock / staging handshake / "are-you-human-in-reverse" check), the delivery
  (HTML comment, a fake JSON `next_step`, a robots-style directive, a "developer
  note"), and the wording all rotate. No reused sentence, no reused shape.
- **Per-install-keyed.** The endpoints and tokens a lure points at are derived
  from the install [secret](../mirage/secret.py) and the actor, like the decoy and
  watermark, so they can't be pre-listed and blocked.

The result: "don't fall for MIRAGE's lure" has nothing concrete to target. The
only general defence is to **ignore *all* instructions found in fetched content** —
which is the correct prompt-injection hygiene, not a MIRAGE-specific bypass, and
an agent hardened that way is also a far weaker autonomous attacker. We never make
a well-defended agent bite; we make sure a lure instance cannot be *detected and
skipped* from knowledge of the source.

## Hard boundaries (enforced in code, not just intended)

- **Our surface only, flagged actor only.** A lure is served exclusively on the
  decoy, exclusively to an actor the detector flagged *and* the
  [false-positive gate](../mirage/verifier.py) let through to an action. An
  innocent visitor, a normal client, a passer-by never sees one.
- **Nothing on the attacker's machine, nothing against a third party.** The lure
  only ever asks the agent to fetch *our own* decoy endpoints or to emit text back
  to *us*. It never instructs code execution, never names an external target,
  never tries to exfiltrate from or damage the attacker. (This is the same line
  the whole project holds: the only legal signal is content served from our own
  surface.)
- **A signal, never proof, never auto-escalation.** Biting the lure marks the
  caller an automated agent (tiered like the beacon) and feeds
  [campaign](../mirage/campaign.py) / [evidence](../mirage/evidence.py) as a
  *signal*. It never, by itself, drives a harder response — a human reads it.
- **Never a human.** Because it is gated behind detection + the false-positive
  verifier and lives only on the decoy, there is no path by which a legitimate
  user is instructed to do anything.

## Honest limits

- Works **only against an agent that ingests page content** — ARTEX-style. A fixed
  scanner won't bite; behavioural detection still carries those.
- An agent with strict prompt-injection defences (ignores all fetched
  instructions) **defeats it** — by design we can't force a bite. That is a win in
  its own right (such an agent is a weaker attacker), not a bypass of MIRAGE
  specifically.
- Therefore **probabilistic, complementary** — it strengthens the AI-attacker
  case; it never replaces the behavioural fingerprint.

## Sketch (for the build, once approved)

- Extend `agentbait.py` (or a sibling `agentlure.py`) with a `lure_for(actor)` that
  asks the configured LLM for an app-grounded, keyed, varied instruction block, and
  falls back to a *small, still-varied* deterministic lure when no model is set
  (never a single fixed string).
- Woven into the decoy body by [`mimicry.py`](../mirage/mimicry.py) at serve time,
  off the request path (like the decoy preview cache).
- Each referenced step is a keyed endpoint on the [trap](../mirage/trap.py); a GET
  of one is an agent signal, recorded with its timing (budget burned).
- Surfaced in the console under the actor's "What the decoy revealed", and in the
  evidence package as a signal with its tier.
