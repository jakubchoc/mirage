"""End-to-end, unlabelled: raw request stream -> sessionize -> classify -> verdict.

We merge the Layer-0 real-tool capture with the real ARTEX sweep into one flat
stream (no labels), let the sessionizer discover sessions by idle gaps, and run
the detector on each. This exercises the whole detection path the way production
would see it: a log in, explained verdicts out.
"""
from __future__ import annotations

from artex_compare import artex_sweep, load_jsonl
from detector import classify
from sessionize import sessionize

REAL_CAPTURE = "capture_real.jsonl"


def main() -> None:
    stream = load_jsonl(REAL_CAPTURE)
    stream += [{"path": request.path, "status": request.status, "ts": request.timestamp}
               for request in artex_sweep()]

    sessions = sessionize(stream)
    print(f"raw stream: {len(stream)} requests -> {len(sessions)} sessions discovered (unlabelled)\n")

    print(f"{'#':>2} {'requests':>8} {'span(s)':>8} {'verdict':9s} {'mode':10s} evidence")
    print("-" * 104)
    for index, session in enumerate(sessions):
        verdict = classify(session)
        label = "ATTACKER" if verdict.is_attacker else "clean"
        span = session[-1].timestamp - session[0].timestamp
        top = verdict.evidence[0] if verdict.evidence else ""
        print(f"{index:>2} {len(session):>8} {span:>8.1f} {label:9s} {verdict.mode:10s} {top[:60]}")

    flagged = sum(classify(session).is_attacker for session in sessions)
    print(f"\n{flagged}/{len(sessions)} sessions flagged as attacker")


if __name__ == "__main__":
    main()
