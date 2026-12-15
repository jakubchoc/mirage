# Brain model comparison

Which model to point MIRAGE's analyst brain at. Every backend assessed the **same** fixed incidents (`benchmarks/run_brain.py`), so this is apples to apples. Numbers are objective; the written assessments in the appendix are where quality shows — read them.

| model | assessments | avg latency | fell back | diverged from rule |
| --- | --- | --- | --- | --- |
| claude-fable-5-2 | 4 | 7.0s | 0/4 | 0/4 |
| claude-haiku-5-5 | 4 | 2.4s | 0/4 | 0/4 |
| heuristic | 4 | 0.0s | 4/4 | 0/4 |
| claude-opus-5-5 | 4 | 4.7s | 0/4 | 0/4 |
| qwen3.6-35b-a3b | 4 | 58.4s | 0/4 | 0/4 |

**fell back** = replies MIRAGE could not parse as valid JSON, so it used the deterministic heuristic (lower is better). **diverged** = the model chose a different response than the rule — not wrong, but worth reading its reasoning.

## Takeaways

- **Fastest:** claude-haiku-5-5 (~2.4s/assessment). **Slowest:** qwen3.6-35b-a3b (~58.4s) — a local model is free but pays in latency.
- **Reliability:** every model returned parseable JSON.
- On the strongest, clear-cut incidents the models agree on the action; divergence from the rule shows on borderline cases, not these — so on obvious attacks the response is reliable whatever the model.
- Quality is in the wording, not the verdict: read the appendix. In this run the hosted Claude models reported confidence more conservatively and consistently framed an IP as a lead, not an identity; the local model was faster to claim high confidence.

## Assessments

### claude-fable-5-2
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

### claude-haiku-5-5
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

### heuristic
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

### claude-opus-5-5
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

### qwen3.6-35b-a3b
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
