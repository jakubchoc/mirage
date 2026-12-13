"""Push until it breaks: how similar can two operators become before their
behavioral fingerprints can no longer tell them apart?

One operator is held fixed; the other is slid toward it in steps. The similarity
at which nearest-neighbour re-identification collapses is the resolution limit.
"""
from __future__ import annotations

import random

from fingerprint import extract_features, reidentification
from operators import AGGRESSIVE_SCANNER, CAUTIOUS_PROBER, blend, generate_session

SESSIONS_PER_OPERATOR = 8
SIMILARITY_STEPS = (0.0, 0.25, 0.5, 0.75, 0.9, 1.0)
ACCURACY_FLOOR = 0.75
SEED = 7


def run() -> None:
    rng = random.Random(SEED)
    print(f"{'similarity':>10} {'accuracy':>9} {'within':>8} {'between':>8}")

    breakpoint_similarity = None
    for toward in SIMILARITY_STEPS:
        sliding = blend(CAUTIOUS_PROBER, AGGRESSIVE_SCANNER, toward)
        labels, vectors = [], []
        for label, operator in (("fixed", AGGRESSIVE_SCANNER), ("sliding", sliding)):
            for _ in range(SESSIONS_PER_OPERATOR):
                labels.append(label)
                vectors.append(extract_features(generate_session(operator, rng)))

        result = reidentification(labels, vectors)
        print(f"{toward:>10.2f} {result['accuracy']:>8.0%} "
              f"{result['within']:>8.2f} {result['between']:>8.2f}")
        if breakpoint_similarity is None and result["accuracy"] < ACCURACY_FLOOR:
            breakpoint_similarity = toward

    print()
    if breakpoint_similarity is None:
        print("fingerprint stayed above the floor at every step (operators remained separable)")
    else:
        print(f"breakpoint: re-identification fell below {ACCURACY_FLOOR:.0%} "
              f"once similarity reached {breakpoint_similarity:.2f}")


if __name__ == "__main__":
    run()
