#!/usr/bin/env python3
"""Layer-0 analysis: does an HTTP-behavioral fingerprint separate actors and
stay stable for the same actor? Reads capture.jsonl + labels.csv, assigns each
request to its labelled actor segment, builds a fingerprint per segment, and
checks two properties:

  stability  -- the same tool run twice -> the SAME fingerprint
  separation -- different tools         -> DIFFERENT fingerprints

stdlib only (no pip).
"""
import csv
import hashlib
import json
import re
import statistics
import sys
from collections import defaultdict

CAP = sys.argv[1] if len(sys.argv) > 1 else "capture.jsonl"
LAB = sys.argv[2] if len(sys.argv) > 2 else "labels.csv"


def ua_family(ua: str) -> str:
    """Strip version numbers so curl/8.5.0 == curl/8.6.0."""
    fam = re.sub(r"[0-9]+(?:\.[0-9]+)*", "", ua or "").strip()
    return fam or "(none)"


def load():
    recs = []
    with open(CAP, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                recs.append(json.loads(line))
    segs = []
    with open(LAB, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            segs.append((row["actor"], float(row["start"]), float(row["end"])))
    return recs, segs


def assign(recs, segs):
    by_actor = defaultdict(list)
    for r in recs:
        for name, start, end in segs:
            if start <= r["ts"] <= end:
                by_actor[name].append(r)
                break
    return by_actor


def fingerprint(reqs):
    """Stable, client-intrinsic signature: header name order+case of the first
    request, the UA family, and the set of methods used."""
    first = reqs[0]
    header_order = tuple(first["header_names"])
    fam = ua_family(first["ua"])
    methods = tuple(sorted({r["method"] for r in reqs}))
    raw = json.dumps([header_order, fam, methods])
    return hashlib.sha1(raw.encode()).hexdigest(), header_order, fam, methods


def gaps(reqs):
    ts = sorted(r["ts"] for r in reqs)
    d = [b - a for a, b in zip(ts, ts[1:])]
    return d


def base(actor_name: str) -> str:
    return re.sub(r"_\d+$", "", actor_name)


def main():
    recs, segs = load()
    by_actor = assign(recs, segs)
    if not by_actor:
        print("no labelled requests found -- did run.sh capture anything?")
        return

    print("=" * 74)
    print("LAYER-0 FINGERPRINT REPORT")
    print("=" * 74)

    cards = {}
    for name, _, _ in segs:
        reqs = by_actor.get(name, [])
        if not reqs:
            continue
        fp, order, fam, methods = fingerprint(reqs)
        g = gaps(reqs)
        med = statistics.median(g) if g else 0.0
        paths = {r["path"] for r in reqs}
        cards[name] = {"fp": fp, "order": order, "fam": fam, "methods": methods,
                       "n": len(reqs), "med_gap": med, "npaths": len(paths)}
        print(f"\n[{name}]  fp={fp[:12]}  reqs={len(reqs)}  distinct_paths={len(paths)}")
        print(f"    ua-family : {fam}")
        print(f"    methods   : {', '.join(methods)}")
        print(f"    median gap: {med:.3f}s  (pacing)")
        print(f"    hdr order : {' '.join(order)}")

    # ---- stability: same base actor across segments -> same fp ----
    print("\n" + "-" * 74)
    print("STABILITY  (same tool run twice -> same fingerprint)")
    by_base = defaultdict(list)
    for name in cards:
        by_base[base(name)].append(name)
    stab_pass = stab_total = 0
    for b, names in sorted(by_base.items()):
        if len(names) < 2:
            continue
        stab_total += 1
        fps = {cards[n]["fp"] for n in names}
        ok = len(fps) == 1
        stab_pass += ok
        print(f"    {b:10s} {names} -> {'SAME  PASS' if ok else 'DIFFER  FAIL'}")
    if stab_total == 0:
        print("    (no repeated actors captured)")

    # ---- separation: different base actors -> different fp ----
    print("\n" + "-" * 74)
    print("SEPARATION  (different tools -> different fingerprints)")
    fp_to_bases = defaultdict(set)
    for name, c in cards.items():
        fp_to_bases[c["fp"]].add(base(name))
    collisions = {fp: bs for fp, bs in fp_to_bases.items() if len(bs) > 1}
    distinct_actors = len(by_base)
    distinct_fps = len(fp_to_bases)
    print(f"    distinct actors   : {distinct_actors}")
    print(f"    distinct fingerprints: {distinct_fps}")
    if collisions:
        for fp, bs in collisions.items():
            print(f"    COLLISION fp={fp[:12]} shared by {sorted(bs)}  FAIL")
    else:
        print("    no two different actors share a fingerprint  PASS")

    # ---- verdict ----
    print("\n" + "=" * 74)
    sep_ok = not collisions
    stab_ok = (stab_total == 0) or (stab_pass == stab_total)
    print(f"VERDICT: separation={'PASS' if sep_ok else 'FAIL'}  "
          f"stability={'PASS' if stab_ok else 'FAIL'}"
          f"{'' if stab_total else ' (untested)'}")
    print("=" * 74)


if __name__ == "__main__":
    main()
