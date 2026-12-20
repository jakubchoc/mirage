# Contributing to MIRAGE

Thanks for looking. MIRAGE is an open-source, self-hosted blue-team defender;
contributions that keep it simple, honest, and safe are very welcome.

## Run it

No install, no dependencies — MIRAGE is **standard-library Python only** (3.11+).
Run everything from the repo root so the `mirage` package is importable:

```bash
python -m mirage scan experiments/layer0/capture_real.jsonl report.html   # one-shot
python -m mirage watch <logfile> --port 8600                              # live console
python -m mirage report <logfile> report.md                              # handoff report
```

The console binds `127.0.0.1` only — it is the operator's own view, never a
public surface.

## Test

```bash
python -m unittest discover -s tests
```

Every change that touches behaviour needs a test. Tests are stdlib `unittest`,
no pip. Keep them fast and deterministic; a couple of deception tests really
sleep the tarpit, so inject a small `tarpit_seconds` in their setup if you add
to them.

## The rules that are not negotiable

These are the project's hard lines. A pull request that crosses one will be
declined, however useful it seems:

- **Nothing runs on, or reaches into, an attacker's machine.** Every response is
  an act of our own server: alert the operator, answer slowly, serve decoy
  content. No code execution, no webcam/screenshot, no "gotcha" taunt. That is
  malware and hack-back, illegal even against an attacker.
- **Judge behaviour, not identity.** The fingerprint reads paths, status, timing
  and payloads — never the claimed identity (User-Agent, IP). An IP is a *lead*,
  never proof of a person.
- **A signal is never proof, and never auto-escalates past the safety floor.** A
  decoy touch or an AI-agent beacon is advisory; the deterministic gate
  (`verdict_confidently_hostile`) caps what any model or signal can trigger.
- **Only our own targets, ever.** All testing is against lab targets we control
  (the layer0 target, a local app, your own Pi) — never a third-party system.
- **Secrets stay local.** The per-install key lives in `~/.mirage/` and is never
  committed; `.env` is git-ignored. Don't log or transmit operator data.

## Conventions

- **English only** in everything committed — code, comments, docs, commit
  messages, names.
- **Clean code:** speaking names, no dead code, comments explain *why* not *what*.
- Keep the install simple (stdlib-only, one `docker compose up`); a new runtime
  dependency needs a strong reason.
- Record experiment findings in a `RESULTS.md` next to the experiment, with
  **honest caveats** — what a result does and does *not* prove. A report that
  hides its own weakness is worth less than one that states it.

## Good first contributions

- A new log connector/format in `connectors.py` (plus a round-trip test).
- A new injection class in `detector.py` — add the regex, map it to a CWE/ATT&CK
  reference in `knowledge.py`, and pin it with a test (attack caught, benign
  clean).
- Docs: a clearer explanation, a worked example, a fixed link.

See `CLAUDE.md` for the current architecture and `CONCEPT.md` for the why.
