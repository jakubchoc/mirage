# Interleaved traffic — why a connector groups by IP

**Question.** The lab (`experiments/layer0/`) ran on localhost, where every actor
arrived in its own time-burst and behavior-over-time alone separated them. Real
traffic is not like that: many visitors overlap request by request. Does MIRAGE
still recover an attacker hiding among concurrent, interleaved visitors — and
what does the connector's `--group-by ip` buy?

**Setup.** `generate.py` writes a synthetic **nginx** access log: an attacker
(`198.51.100.23`, an `sqlmap`-style recon + injection sweep at machine pace) and
a human (`203.0.113.90`, browsing with think-time), their requests interleaved
line by line. `evaluate.py` parses it with the nginx connector and runs detection
twice — grouping by client IP, then not grouping. The IP only GROUPS candidate
sessions; each verdict is still computed from behavior alone.

## Result (reproducible, seed=7)

| grouping | attacker flagged | browser flagged | note |
|---|---|---|---|
| **by IP** | **yes** — injection 0.70, recon 0.60 | no (0.00) | attacker's sweep stands out once isolated |
| none | **no** — top score 0.47 | no | interleaving blends the two IPs; the attacker is diluted *under* the 0.50 line |

Without grouping, the segmenter cut the stream into blended sessions that each
mixed both IPs, and the attacker's signal never reached threshold — a **missed
detection**. Grouping by IP first, then judging behavior within each group,
turned that miss into two clean flags while leaving the browser untouched.

## What this does and does NOT prove

- It **does** show the practical need for a grouping key in live traffic, and
  that IP-to-group + behavior-to-judge resolves the interleaving case cleanly —
  without the verdict ever reading identity.
- Grouping by IP **over-segments**: the attacker's nine requests came out as a
  couple of flagged sessions plus a sub-threshold remainder. That is the safe
  failure mode (an attacker is never hidden inside a larger group; at worst the
  same actor raises a few alerts), already noted in `mirage/cluster.py`.
- It does **not** solve an attacker who **rotates IP every request** — that
  defeats IP grouping specifically. Behavior still judges each resulting sliver,
  and the watermark/memory layers are what re-link one actor across identities;
  this experiment is only about the common concurrent-visitors case.
- Behind a CDN/proxy the log must carry the **real client IP**
  (`CF-Connecting-IP` / first `X-Forwarded-For` hop), or every visitor collapses
  into one group. The connector reads it; configuring the log to record it is on
  the operator.

## Run it

```
python experiments/interleaved/evaluate.py
```
