# Multi-IP / NAT — the source IP is not the signal

Every actor in Layer-0 and the ARTEX duel shared one IP (`127.0.0.1`). That left a
fair question open: does MIRAGE secretly lean on the IP? This experiment puts the
IP deliberately at odds with the truth and measures what survives.

**The design answer first:** `mirage/cluster.py` orders the stream by time and cuts
on behavioural divergence. `_ordered_requests` builds `Request(path, status, ts)` —
the source IP is never read. Clustering is IP-blind *by construction*; this
experiment confirms the consequence end to end.

Traffic is deterministic and synthetic (not real tools — see caveats). Generate it
with `python generate.py`, score it with `python evaluate.py`.

| stream | IPs | true actors | recovered | purity | attacker hits | false alarms |
|---|---|---|---|---|---|---|
| `rotation` | 10 | 1 | 2 | 100% | 10/10 (100%) | — |
| `two_tools` | 2 | 2 | 4 | 93% | 12/15 (80%) | — |
| `nat` | 1 | 4 | 3 | 63% | 10/10 (100%) | 1/17 (6%) |
| `nat_interleaved` | 1 | 4 | 2 | 37% | 3/10 (30%) | 0/17 (0%) |

## Reading

- **`rotation` — IP rotation defeats IP-based defences, not MIRAGE.** One scanner
  sends every request from a *different* source IP. An IP allow/deny list sees ten
  strangers; MIRAGE sees one behaviour and flags all ten requests. (It over-cut
  into two segments rather than one — the safe failure mode: a defender that raises
  one actor as two alerts never hides an attacker inside a crowd.)

- **`two_tools` — separation is behavioural, not per-IP.** A recon scanner and an
  injection prober from two IPs stay apart (93% purity). Recall is 80% because
  over-segmentation leaves a few short pieces below the flag threshold; the actors
  are still caught, just occasionally as an extra quiet sliver.

- **`nat` — a scanner hiding behind a shared IP is still isolated.** Three benign
  users and one scanner all sit behind one NAT address, in non-overlapping bursts.
  The scanner is caught in full (100%) with a single benign request swept at a
  boundary (6%). The three benign users collapse into fewer segments than people —
  that is *correct*: three humans browsing the same way are one behavioural class,
  and an IP-keyed system would have lumped them anyway.

- **`nat_interleaved` — the honest open limit.** The same cast, now concurrent
  request-by-request, drops recall to 30%. `cluster.py` says it plainly: it
  segments, it does not yet untangle genuinely interleaved sessions. Pulling two
  actors apart inside the same instants needs per-request assignment (or a weak
  non-behavioural stitch hint — header/TLS order), and waits for that work.

## Caveats

- **Synthetic, deterministic traffic** — hand-built benign/recon/injection patterns,
  not captured from real tools. It demonstrates the IP-blindness property and the
  concurrency limit; it is not a measurement of real-world accuracy (Gates 4–5 and
  the duel used real tools, on a single IP).
- **Over-segmentation** is MIRAGE's chosen failure mode; it inflates the actor count
  but never merges an attacker into a benign crowd.
- The interleaved result is kept in the table on purpose — the boundary is part of
  the finding, not a thing to hide.
