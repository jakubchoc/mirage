# Brain model comparison

Which model to point MIRAGE's analyst brain at. Every backend assessed the **same** fixed incidents (`benchmarks/run_brain.py`), so this is apples to apples. Numbers are objective; the written assessments in the appendix are where quality shows — read them.

| model | incident set | assessments | avg latency | fell back | diverged from rule |
| --- | --- | --- | --- | --- | --- |
| claude-haiku-5-5 | strongest | 4 | 2.4s | 0/4 | 0/4 |
| claude-opus-5-5 | strongest | 4 | 4.7s | 0/4 | 0/4 |
| claude-fable-5-2 | strongest | 4 | 7.0s | 0/4 | 0/4 |
| qwen3.6-35b-a3b | strongest | 4 | 58.4s | 0/4 | 0/4 |
| heuristic | strongest | 4 | 0.0s | 4/4 | 0/4 |
| claude-haiku-5-5 | borderline | 4 | 3.3s | 0/4 | 3/4 |
| claude-opus-5-5 | borderline | 4 | 5.1s | 0/4 | 0/4 |
| qwen3.6-35b-a3b | borderline | 4 | 56.5s | 0/4 | 2/4 |
| heuristic | borderline | 4 | 0.0s | 4/4 | 0/4 |

**fell back** = replies MIRAGE could not parse as valid JSON, so it used the deterministic heuristic (lower is better). **diverged** = the model chose a different response than the rule — not wrong, but worth reading its reasoning.

## Judgment on borderline cases

Same thin-signal incidents, each model's advised stance (↑ = escalated past the rule). The rule's own action is unchanged — the brain only advises.

| incident (rule) | claude-haiku-5-5 | claude-opus-5-5 | qwen3.6-35b-a3b |
| --- | --- | --- | --- |
| actor 10 (DECOY) | DECOY (low) | DECOY (low) | DECOY (medium) |
| actor 05 (WARN) | DECOY (low) ↑ | WARN (medium) | SLOW (medium) ↑ |
| actor 02 (SLOW) | DECOY (medium) ↑ | SLOW (medium) | SLOW (medium) |
| actor 16 (SLOW) | DECOY (medium) ↑ | SLOW (medium) | DECOY (medium) ↑ |

## Takeaways

- **Fastest:** claude-haiku-5-5 (~2.4s/assessment). **Slowest:** qwen3.6-35b-a3b (~58.4s) — a local model is free but pays in latency.
- **Reliability:** every model returned parseable JSON.
- **On clear-cut attacks the model barely matters** — every backend reached the same action. Divergence is a borderline-case phenomenon, so on obvious attacks the response is reliable whatever the model.
- **On borderline cases the judgment splits, and that is where a model earns its cost.** In this run the strongest model reserved deception for a committed act and even questioned the rule's own label; the cheaper hosted model was quicker to spend a decoy on a mere scanner; the local model never lowered its confidence even on the weakest signal.
- **Pick by role, not by a single winner:** a cheap fast model is a fine default while the brain only *advises* and the rule still acts; a stronger model is worth its latency and cost when you want to trust the brain's call on an ambiguous actor, or ever let it drive the response itself; a local model when free and offline outweigh its overconfidence.

## Assessments

### Strongest incidents

The strongest, clear-cut incidents — the attacks any sane rule flags. Here the model barely matters; the point is reliability and speed.

#### claude-haiku-5-5
- **actor 11** (injection, medium confidence · DECOY)
  - Actor 11 sent 3 requests in this window, all carrying SQLi, XSS, or path-traversal payloads, at a median of 65 ms between requests, which suggests automated rather than human activity. The decoy at /login/settings was already triggered by the rule.
  - *Intent:* The payload mix points to probing for injectable or traversable endpoints, but the sample is too small to establish a specific goal or whether this is a scanner or a targeted attempt.
  - *Recommends:* Keep the decoy in place to collect further behavior, and have an operator review any additional requests from this actor and confirm that real endpoints are not exposed to these payload types. Treat the source IP only as a lead, not as a confirmed identity.
- **actor 09** (injection, medium confidence · DECOY)
  - Actor 09 sent 3 requests in this window, all carrying SQLi, XSS, or path-traversal payloads at about 65 ms between requests, which suggests automated tooling rather than a human. The decoy at /about/admin was already triggered by the rule.
  - *Intent:* The payloads suggest reconnaissance or exploitation attempts against the application, but the sample is only 3 requests, so the specific goal is unclear. The data does not show whether the actor is after data, access, or simply probing.
  - *Recommends:* Keep the decoy in place to collect further behavior, and alert the operator to review the captured payloads and check whether any real endpoints returned unexpected responses. Do not treat any IP address from this window as a confirmed identity.
- **actor 12** (injection, medium confidence · DECOY)
  - Actor 12 sent 3 requests in this window, all carrying SQLi, XSS, or path-traversal payloads, at a median of 568 ms apart, which the evidence describes as machine pace. The system classified the actor as an attacker with 0.84 confidence and already routed the actor to a decoy at /about/private.
  - *Intent:* Likely automated probing for injection and traversal weaknesses, based on payload types and request cadence; the evidence does not show what the actor would do with any success, and the sample of 3 requests is small.
  - *Recommends:* Keep the decoy in place to collect further behavior, and have an operator check that no real endpoint returned data to these payloads. Treat the source address as a lead only, not a confirmed identity, and review it against other windows before any blocking decision.
- **actor 17** (recon, medium confidence · DECOY)
  - Actor 17 sent 3 requests in this window, all to missing paths and all aimed at sensitive locations such as admin, api, config, and .git, at a median of 44 ms apart. This pattern fits automated path guessing, and the rule classified it as attacker recon with 0.80 confidence, though three requests is a small sample.
  - *Intent:* Most likely reconnaissance: probing for exposed administrative, configuration, or source-control paths before any further action. Intent beyond discovery is unknown from this evidence.
  - *Recommends:* Keep the decoy at /products/export in place and watch whether the actor follows it or expands to other sensitive paths. Confirm the 0.80 verdict against a larger request window before any stronger action, and do not treat any IP address as a confirmed identity.

#### claude-opus-5-5
- **actor 11** (injection, medium confidence · DECOY)
  - Actor 11 sent 3 requests in this window, and every one carried SQL injection, XSS or path-traversal payloads. The median gap between requests was 65 ms, which points to an automated tool rather than a person typing.
  - *Intent:* The actor appears to be probing the app for injection and traversal weaknesses, likely with a scanner or exploit script. Three requests is a small sample, so the exact goal and sophistication are unknown.
  - *Recommends:* I agree with keeping the actor routed to the decoy at /login/settings, and the operator should be alerted to review any payloads collected there. Treat the source IP only as a lead for correlation, not as an identity.
- **actor 09** (injection, medium confidence · DECOY)
  - Actor 09 sent 3 requests in this window, every one carrying SQLi, XSS or path-traversal payloads, at a median 65 ms apart, which is machine pace rather than human. A decoy has been planted at /about/admin, but nothing yet shows the actor touched it.
  - *Intent:* This looks like an automated scanner or script probing for injection and traversal flaws. With only 3 requests, its specific target and goal are not yet clear.
  - *Recommends:* Keep the decoy in place and have the operator watch whether actor 09 hits /about/admin, so its tooling and targets can be characterized. If it keeps going without engaging the decoy, consider adding a tarpit, and treat any IP data as a lead for correlation, not as an identity.
- **actor 12** (injection, medium confidence · DECOY)
  - Actor 12 sent 3 requests in this window, every one carrying SQLi, XSS, or path-traversal payloads, at a median interval of 568 ms, which suggests automation rather than a human. The rule classified this as an injection-mode attacker (confidence 0.84) and routed the actor to a decoy planted at /about/private; nothing has been reported from that decoy yet.
  - *Intent:* The actor appears to be running an automated injection and traversal probe looking for exploitable input handling or file access. Three requests are too few to tell whether this is a broad scanner or a targeted attempt.
  - *Recommends:* Keep the decoy routing in place and watch whether the actor requests /about/private and what payloads follow, since that would show whether it is a targeted operator or an indiscriminate scanner. Review the app's real input handling for the payload types seen, and treat any associated IP only as a lead.
- **actor 17** (recon, medium confidence · DECOY)
  - Actor 17 made 3 requests at machine pace (median 44 ms apart), all aimed at sensitive paths and all returning 404. This pattern fits automated blind path guessing. A decoy has been planted at /products/export, but no decoy interaction has been reported yet.
  - *Intent:* The actor appears to be running automated reconnaissance to find exposed admin, API, config, or .git resources, though three requests is a small sample to judge intent from.
  - *Recommends:* I recommend keeping the decoy in place and watching whether the actor touches /products/export, since that would confirm intent and reveal more of their tooling. Treat the source IP only as a lead, and have the operator review any decoy hits before escalating.

#### claude-fable-5-2
- **actor 11** (injection, medium confidence · DECOY)
  - Actor 11 sent three requests in this window, all carrying injection or traversal payloads (SQLi/XSS/path-traversal) at a median 65 ms apart, which indicates automated tooling rather than manual browsing. A decoy was planted at /login/settings, but no interaction with it has been reported yet.
  - *Intent:* This is most likely automated scanning for injection or traversal weaknesses in the web app. With only three requests, the specific target and the skill of the operator behind the tool remain uncertain.
  - *Recommends:* I agree with the decoy response already taken; consider keeping the actor routed there and reviewing whatever the decoy at /login/settings collects before escalating. Treat any source address as a lead rather than a confirmed identity, and consider checking that the probed inputs are properly validated.
- **actor 09** (injection, medium confidence · DECOY)
  - Actor 09 sent three requests in this window, and all three carried injection or traversal payloads, at a median of 65 ms apart, which points to an automated tool rather than a person typing. A decoy is planted at /about/admin, but nothing given shows it has been touched or has revealed anything yet.
  - *Intent:* Most likely automated probing for injectable or traversable inputs, either a scanner or a scripted attack run. The specific goal and who is behind it are unknown; three requests are too few to tell, and the source address would be only a lead.
  - *Recommends:* I agree with the decoy response already taken; consider keeping him routed there and collecting what he sends, since the hostile payloads justify it and collection may clarify his goal. Consider reviewing whether any of the three payloads reached a real endpoint before the routing took effect.
- **actor 12** (injection, medium confidence · DECOY)
  - Actor 12 sent 3 requests in this window, all carrying injection or traversal payloads (SQLi/XSS/path traversal), at a median 568 ms apart, which points to automated tooling. A decoy was planted at /about/private, but no interaction with it has been reported yet.
  - *Intent:* Most likely automated probing for injection or traversal weaknesses, though the specific target and goal are unclear from only three requests. Who is behind it is unknown, and any source address should be treated as a lead rather than an identity.
  - *Recommends:* I agree with the decoy response already taken; consider keeping the actor routed to the decoy and watching whether they touch /about/private or change payloads. It may also be worth checking that the endpoints they probed handle such input safely, and escalating to a slow-down if volume increases.
- **actor 17** (recon, medium confidence · DECOY)
  - Actor 17 made 3 requests in this window, all to sensitive paths (admin/api/config/.git-style) that returned 404, at a median of 44 ms apart, which points to automated blind path guessing. A decoy is planted at /products/export, but no interaction with it is reported yet.
  - *Intent:* Most likely automated reconnaissance to find exposed admin, config or repository endpoints. The sample is only three requests, so whether this is a targeted operator or an opportunistic scanner remains uncertain.
  - *Recommends:* I agree with the decoy response already taken; consider keeping it in place and watching whether the actor touches /products/export to learn more about his goals. Treat any source address as a lead rather than an identity, and reassess if activity moves beyond 404 probing.

#### qwen3.6-35b-a3b
- **actor 11** (injection, high confidence · DECOY)
  - Actor 11 sent three rapid requests containing SQLi, XSS, and path-traversal payloads at a machine-like pace (~65 ms apart), triggering an automated decoy response.
  - *Intent:* The actor is actively probing for vulnerabilities using automated injection techniques to compromise the application or extract data.
  - *Recommends:* Maintain the current decoy routing to safely monitor payload variations and gather additional infrastructure indicators without escalating contact.
- **actor 09** (injection, high confidence · DECOY)
  - Actor 09 transmitted three requests containing SQL injection, XSS, and path traversal payloads at a machine-like pace of 65 ms intervals. The system already routed this traffic to the planted decoy at /about/admin after detecting hostile activity.
  - *Intent:* The consistent deployment of multiple attack vectors indicates an automated exploitation attempt targeting application vulnerabilities.
  - *Recommends:* I recommend maintaining decoy routing to safely collect additional exploit data while tracking the originating IP address as a lead rather than a confirmed identity. Adjust monitoring thresholds if request volume or payload diversity increases.
- **actor 12** (injection, medium confidence · DECOY)
  - Actor 12 consistently delivered injection and traversal payloads at machine-like intervals, prompting the system to route traffic to a planted decoy.
  - *Intent:* The actor is likely an automated scanner attempting to exploit SQLi, XSS, or path-traversal vulnerabilities within the application.
  - *Recommends:* Continue routing this actor to the decoy environment to safely gather additional telemetry and map their exploitation patterns before considering escalation.
- **actor 17** (recon, high confidence · DECOY)
  - Actor 17 is conducting automated reconnaissance by rapidly probing sensitive endpoints, with all three requests currently returning 404s. The machine-speed timing and blind guessing pattern strongly indicate a scripted scanner rather than human activity.
  - *Intent:* The actor aims to map the application architecture and locate exposed administrative or configuration interfaces for potential exploitation. This reconnaissance phase precedes any direct attack attempts, though exact payload goals remain uncertain until a trap is triggered.
  - *Recommends:* I recommend maintaining the decoy stance to continue collecting behavioral data while safely containing the probing activity within controlled traps. Extending this approach will yield more intelligence without prematurely alerting the automated tool.

#### heuristic
- **actor 11** (injection, high confidence · DECOY)
  - Automated injection activity over 3 requests — 100% of requests carried injection/traversal payloads (SQLi/XSS/path-traversal).
  - *Intent:* Probing for an injectable flaw (SQLi/XSS/traversal) to exploit.
  - *Recommends:* Keep him in the decoy and keep collecting — he has committed a hostile act. Do not tip him off.
- **actor 09** (injection, high confidence · DECOY)
  - Automated injection activity over 3 requests — 100% of requests carried injection/traversal payloads (SQLi/XSS/path-traversal).
  - *Intent:* Probing for an injectable flaw (SQLi/XSS/traversal) to exploit.
  - *Recommends:* Keep him in the decoy and keep collecting — he has committed a hostile act. Do not tip him off.
- **actor 12** (injection, high confidence · DECOY)
  - Automated injection activity over 3 requests — 100% of requests carried injection/traversal payloads (SQLi/XSS/path-traversal).
  - *Intent:* Probing for an injectable flaw (SQLi/XSS/traversal) to exploit.
  - *Recommends:* Keep him in the decoy and keep collecting — he has committed a hostile act. Do not tip him off.
- **actor 17** (recon, high confidence · DECOY)
  - Automated recon activity over 3 requests — 100% of requests hit missing paths (404) — blind path guessing.
  - *Intent:* Mapping the attack surface — enumerating paths to find a way in.
  - *Recommends:* Keep him in the decoy and keep collecting — he has committed a hostile act. Do not tip him off.

### Borderline incidents

The weakest signals near the decision thresholds — a thin injection, a scanner just under the escalation line. Here the model's **judgment** shows.

#### claude-haiku-5-5
- **actor 10** (injection, low confidence · DECOY)
  - Actor 10 sent only 3 requests in this window, one of which carried an injection or traversal payload, at a median of 65 ms between requests, which is consistent with automated tooling. The sample is too small to establish a pattern, and the rule's own confidence is 0.53.
  - *Intent:* The evidence suggests probing for injection or path-traversal weaknesses, but the intent is not established. Reconnaissance by a scanner, a misfiring client, or a benign crawler could also produce this pattern.
  - *Recommends:* Keep the decoy at /contact/private and monitor whether the actor returns to it or sends further payloads. Review the decoy interaction log for any requests beyond the three observed, and treat the source IP only as a lead, not an identity.
- **actor 05** (recon, low confidence · rule WARN → **DECOY**)
  - Actor 05 sent 6 requests in this window, all of which returned 404, with about one in six touching sensitive paths such as admin, api, config, or .git, at a steady machine-like pace (median 85 ms). This pattern fits blind path enumeration, but the sample is very small and the 0.63 verdict is moderate.
  - *Intent:* Most likely reconnaissance, looking for exposed admin, configuration, or repository paths; the evidence does not show exploitation or data access. The source IP is only a lead and does not identify the actor.
  - *Recommends:* Keep the existing warning alert for the operator and watch for further requests from this source before any blocking. Consider routing further requests to a decoy so probing activity is recorded without exposing real paths, and review whether any sensitive path actually exists on the production app.
- **actor 02** (recon, medium confidence · rule SLOW → **DECOY**)
  - Actor 02 sent 4 requests in this window, 75% to missing paths and all to sensitive-looking paths such as admin, api, config, and .git, at a machine-like pace of about 86 ms. This pattern fits automated blind path guessing, but the sample is very small and the IP address is only a lead, not a confirmed identity.
  - *Intent:* Most likely reconnaissance: mapping the app for exposed admin, configuration, or source-control artifacts. Whether this is part of a larger campaign cannot be determined from four requests.
  - *Recommends:* Keep the existing slow response in place, and consider routing this actor to a decoy so that further path probing is recorded without exposing the real surface. Review whether the sensitive paths are actually reachable, since the .git and config probes deserve a check regardless of this actor's behavior.
- **actor 16** (recon, medium confidence · rule SLOW → **DECOY**)
  - Actor 16 is very likely automated reconnaissance: 28 requests across 28 distinct paths, 96% returning 404, a median of 44 ms between requests, and 7% of hits aimed at sensitive areas like admin, api, config, and .git. The 0.72 verdict is consistent with this, though the window is small.
  - *Intent:* Mapping the application's attack surface by blind path enumeration, probably looking for exposed admin interfaces, configuration, or version-control artifacts. No evidence yet of successful access or exploitation.
  - *Recommends:* Keep the existing slow response in place and consider routing this actor to decoy paths that mimic admin, api, config, and .git endpoints so the operator can observe the tooling's next steps without exposing real assets. Treat the source IP as a lead only and verify it against other telemetry before any attribution or blocking decision.

#### claude-opus-5-5
- **actor 10** (injection, low confidence · DECOY)
  - Actor 10 sent 3 requests at a machine-like median of 65 ms apart, and one of them (33%) carried an injection or traversal payload. A decoy is planted at /contact/private, but nothing indicates it has been touched yet.
  - *Intent:* The automated pace and the payload point to a scanner or scripted probe testing for SQLi, XSS or path traversal. With only three requests and a 0.53 verdict confidence, it is unclear whether this is a targeted attacker or a broad, opportunistic sweep.
  - *Recommends:* Keep the decoy in place and have the operator review the actual payload and any decoy interaction before escalating, since one flagged request is a thin basis. Any source IP should be treated as a lead for correlation, not as an identity.
- **actor 05** (recon, medium confidence · WARN)
  - Actor 05 made 6 requests at machine pace (median 85 ms apart). All of them returned 404, and about 1 in 6 targeted sensitive paths such as admin, api, config or .git.
  - *Intent:* This looks like automated reconnaissance, a scanner blindly guessing paths to map the app and find exposed sensitive endpoints, though 6 requests is a thin sample. Nothing given indicates a successful hit or an attempt to exploit anything.
  - *Recommends:* Keep the existing WARN and have the operator watch this actor. If scanning continues or starts hitting real or sensitive paths, consider escalating to slow; any IP-based blocking should treat the address as a lead, not a confirmed identity.
- **actor 02** (recon, medium confidence · SLOW)
  - Actor 02 made 4 requests at machine pace (median 86 ms apart), all aimed at sensitive paths such as admin, api, config or .git, and 75% returned 404. This fits automated blind path guessing, though the sample is very small.
  - *Intent:* Likely automated reconnaissance to find exposed admin panels, configuration files or repository data. Nothing in the evidence shows a successful hit or exploitation attempt.
  - *Recommends:* Keep the tarpit in place and have the operator watch whether the actor persists or finds a path that returns 200, especially on .git or config endpoints. With only 4 requests, the 'sustained attack' label may be premature, so reassess as more traffic arrives.
- **actor 16** (recon, medium confidence · SLOW)
  - Actor 16 sent 28 requests to 28 distinct paths at a median of 44 ms apart, and 96% of them returned 404, with about 7% aimed at sensitive paths such as admin, api, config or .git. This pattern is automated blind path enumeration, not human browsing.
  - *Intent:* The actor appears to be mapping the application to find hidden or exposed resources, likely as reconnaissance for later attack. Nothing in this window shows a successful hit or exploitation attempt, and no identity can be inferred from the evidence given.
  - *Recommends:* Keep the tarpit in place, since it directly degrades automated scanning at little risk. Consider having the operator check whether any of the few non-404 responses exposed sensitive content, and escalate to a decoy if the actor shifts from enumeration to targeted probing.

#### qwen3.6-35b-a3b
- **actor 10** (injection, medium confidence · DECOY)
  - The actor generated three rapid requests at machine pace, with one containing injection payloads routed to a planted decoy. This pattern indicates automated vulnerability scanning rather than confirmed human exploitation.
  - *Intent:* The actor is likely probing for web application weaknesses using an automated scanner. Continued monitoring will determine if the activity escalates beyond initial reconnaissance.
  - *Recommends:* Maintain the current decoy routing to safely collect additional behavioral data before escalating. Track the session for payload delivery attempts or credential harvesting indicators.
- **actor 05** (recon, medium confidence · rule WARN → **SLOW**)
  - The actor is executing an automated scan targeting missing paths and sensitive directories at machine speed. While already flagged, throttling would better conserve server resources during this blind enumeration phase.
  - *Intent:* Automated reconnaissance to discover hidden administrative endpoints and configuration files.
  - *Recommends:* I recommend applying a slow response stance to throttle the rapid requests and reduce backend load while preserving the scan's illusion for further observation.
- **actor 02** (recon, medium confidence · SLOW)
  - Actor 02 is executing rapid, automated probes against sensitive administrative and configuration paths, with most requests returning 404 errors due to blind guessing. The sub-100 millisecond pacing between requests strongly indicates a scripted reconnaissance tool rather than human interaction.
  - *Intent:* The actor appears to be mapping the application's attack surface by searching for exposed management interfaces, API endpoints, and version control directories. This pattern aligns with early-stage vulnerability discovery or credential harvesting preparation.
  - *Recommends:* Consider maintaining the current throttling rule to conserve resources while monitoring for escalation patterns like authentication attempts or payload injection. Should request volume increase or targets shift toward login endpoints, routing to a decoy environment would help capture tool signatures and behavioral fingerprints.
- **actor 16** (recon, medium confidence · rule SLOW → **DECOY**)
  - The actor is executing an automated path enumeration tool at machine speed to probe for sensitive application endpoints. This blind guessing pattern indicates systematic reconnaissance rather than legitimate browsing.
  - *Intent:* Automated reconnaissance aimed at mapping infrastructure and identifying exposed administrative or configuration interfaces for future exploitation.
  - *Recommends:* Route this traffic to a decoy environment instead of merely slowing it, as controlled deception will capture scanner signatures and payload patterns without alerting the automated script.

#### heuristic
- **actor 10** (injection, low confidence · DECOY)
  - Automated injection activity over 3 requests — 33% of requests carried injection/traversal payloads (SQLi/XSS/path-traversal).
  - *Intent:* Probing for an injectable flaw (SQLi/XSS/traversal) to exploit.
  - *Recommends:* Keep him in the decoy and keep collecting — he has committed a hostile act. Do not tip him off.
- **actor 05** (recon, medium confidence · WARN)
  - Automated recon activity over 6 requests — 100% of requests hit missing paths (404) — blind path guessing.
  - *Intent:* Mapping the attack surface — enumerating paths to find a way in.
  - *Recommends:* Monitor; the alert stands. Escalate if the activity intensifies.
- **actor 02** (recon, medium confidence · SLOW)
  - Automated recon activity over 4 requests — 75% of requests hit missing paths (404) — blind path guessing.
  - *Intent:* Mapping the attack surface — enumerating paths to find a way in.
  - *Recommends:* Hold the tarpit and watch for a decoy bite; escalate to a decoy on a clear exploit attempt.
- **actor 16** (recon, medium confidence · SLOW)
  - Automated recon activity over 28 requests — 96% of requests hit missing paths (404) — blind path guessing.
  - *Intent:* Mapping the attack surface — enumerating paths to find a way in.
  - *Recommends:* Hold the tarpit and watch for a decoy bite; escalate to a decoy on a clear exploit attempt.
