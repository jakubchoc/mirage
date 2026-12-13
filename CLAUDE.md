# MIRAGE — working conventions

Open-source, self-hosted autonomous blue-team defender. Blue sibling of ARTEX.
This is a **public repo, not a product**. Full concept in `CONCEPT.md`.

## Language
**Everything committed to this repo is in English** — code, comments, docs,
`.md` notes, commit messages, variable/function names. (Conversation with the
user may be Czech, but nothing Czech goes into the repo.)

## Current phase
Concept + **de-risk experiments** (`experiments/layer0/`). No production code
yet. We validate the core assumption before building: is a behavioral
fingerprint stable (same actor → same signature) and separable (different
actors → different signatures)?

## Running the experiments
They run in **Kali (WSL) on localhost**, so every actor shares IP 127.0.0.1 and
is separated purely by behavior. Invoke via PowerShell (Git Bash mangles the
`/mnt/c` path; WSL calls are reliable from PowerShell):

```powershell
wsl -d kali-linux -- bash /mnt/c/Users/jakub/Documents/git/mirage/experiments/layer0/run.sh
wsl -d kali-linux -- bash -lc "cd /mnt/c/Users/jakub/Documents/git/mirage/experiments/layer0 && python3 analyze.py"
```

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
