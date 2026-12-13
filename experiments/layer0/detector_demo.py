"""Run the detector over every Layer-0 actor plus ARTEX and print its verdicts.

A sanity check for the detection brick: benign actors (browser, crawler) should
come back clean, scanners/recon/injection and the real ARTEX sweep should be
flagged — with the evidence that drove each call.
"""
from __future__ import annotations

from artex_compare import actor_name, artex_sweep, chunks, real_sessions
from detector import classify

ARTEX_CHUNKS = 6


def main() -> None:
    sessions = {actor_name(segment): requests for segment, requests in real_sessions().items()}
    sweep = artex_sweep()
    for index, piece in enumerate(chunks(sweep, ARTEX_CHUNKS)):
        sessions[f"artex_{index}"] = piece

    print(f"{'actor':14s} {'verdict':9s} {'score':>6s} {'mode':10s} evidence")
    print("-" * 100)
    for actor in sorted(sessions):
        verdict = classify(sessions[actor])
        label = "ATTACKER" if verdict.is_attacker else "clean"
        top = verdict.evidence[0] if verdict.evidence else ""
        print(f"{actor:14s} {label:9s} {verdict.score:6.2f} {verdict.mode:10s} {top}")

    print("\nfull evidence for one ARTEX chunk:")
    artex = next(requests for actor, requests in sessions.items() if actor.startswith("artex"))
    for line in classify(artex).evidence:
        print(f"  - {line}")


if __name__ == "__main__":
    main()
