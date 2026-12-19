"""Score the false-positive gate on benign-automated vs hostile traffic.

For each labelled actor we run the real pipeline — classify the behaviour, decide
the graded response, and take the deterministic second opinion (the gate) — and
ask two questions:

  precision  of the benign actors, how many escaped an ACTIVE measure (a tarpit
             or a decoy)? Every one should — warning the operator is fine, but we
             must never slow or lure a real client.
  recall     of the hostile actors, how many drew an active measure? Every one
             should.

We feed each labelled actor its own requests (segmentation is proven separately
in experiments/multi_ip), so this isolates the verdict + the gate — the precision
question — from the clustering question.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from mirage.detector import classify
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.response import Responder, Stance
from mirage.secret import load_or_create
from mirage.verifier import verify
from mirage.appmodel import learn

HERE = Path(__file__).parent
CAPTURE = HERE / "mixed_traffic.jsonl"


def _load():
    records = [json.loads(line) for line in CAPTURE.read_text(encoding="utf-8").splitlines() if line.strip()]
    actors: dict[str, dict] = {}
    for record in records:
        actor = actors.setdefault(record["_actor"], {"klass": record["_class"], "records": []})
        actor["records"].append(record)
    return records, actors


def _assess(responder: Responder, actor: str, records: list[dict]) -> dict:
    requests = [Request(r["path"], r["status"], r["ts"]) for r in records]
    verdict = classify(requests)
    detection = Detection(actor, requests, verdict, None)
    response = responder.respond(detection)
    verification = verify(Incident(detection, response, ()), None, None)
    active = response.stance >= Stance.SLOW
    return {
        "score": verdict.score,
        "mode": verdict.mode,
        "flagged": verdict.is_attacker,
        "stance": response.label,
        "active": active,
        "held": "possible false positive" in response.reason,
        "upheld": verification.upheld,
    }


def main() -> None:
    records, actors = _load()
    responder = Responder(learn([r for r in records if r["_class"] == "benign"]), load_or_create())
    print(f"{'actor':>11} {'class':>8} {'score':>5} {'mode':>9} {'flagged':>7} {'stance':>6} "
          f"{'active':>6} {'gate':>10}")
    results = {}
    for actor, data in actors.items():
        row = _assess(responder, actor, data["records"])
        results[actor] = (data["klass"], row)
        gate = "HELD" if row["held"] else ("verified" if row["flagged"] else "")
        print(f"{actor:>11} {data['klass']:>8} {row['score']:>5.2f} {row['mode']:>9} "
              f"{str(row['flagged']):>7} {row['stance']:>6} {str(row['active']):>6} {gate:>10}")

    benign = [row for klass, row in results.values() if klass == "benign"]
    hostile = [row for klass, row in results.values() if klass == "hostile"]
    protected = sum(not row["active"] for row in benign)
    caught = sum(row["active"] for row in hostile)
    saved = [actor for actor, (klass, row) in results.items()
             if klass == "benign" and row["flagged"] and not row["active"]]
    print()
    print(f"precision: {protected}/{len(benign)} benign actors drew NO active measure "
          f"(tarpit/decoy)")
    print(f"recall:    {caught}/{len(hostile)} hostile actors drew an active measure")
    if saved:
        print(f"gate saved (flagged but held at WARN): {', '.join(saved)}")


if __name__ == "__main__":
    main()
