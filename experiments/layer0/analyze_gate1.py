#!/usr/bin/env python3
"""Gate 1 analysis: when the client-level fingerprint COLLIDES (everyone uses
curl), can a BEHAVIORAL fingerprint still re-identify the same operator and
separate different ones?

Shift from Gate 0: behaviour is fuzzy, so we don't hash it -- we build a
feature vector per session, normalise, and measure distances. The headline
metric is nearest-neighbour re-identification: for each session, is its most
similar OTHER session the same operator?

stdlib only.
"""
import csv
import hashlib
import json
import math
import re
import statistics
import sys
from collections import defaultdict

CAP = sys.argv[1] if len(sys.argv) > 1 else "capture_g1.jsonl"
LAB = sys.argv[2] if len(sys.argv) > 2 else "labels_g1.csv"

SENSITIVE = re.compile(r"admin|login|\.git|\.env|backup|wp-|phpmyadmin|secret|config|api|hidden|server-status")


def ua_family(ua):
    return re.sub(r"[0-9]+(?:\.[0-9]+)*", "", ua or "").strip() or "(none)"


def base(name):
    return re.sub(r"_\d+$", "", name)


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
    by = defaultdict(list)
    for r in recs:
        for name, s, e in segs:
            if s <= r["ts"] <= e:
                by[name].append(r)
                break
    order = [n for n, _, _ in segs if by.get(n)]
    return by, order


def client_fp(reqs):
    first = reqs[0]
    raw = json.dumps([first["header_names"], ua_family(first["ua"])])
    return hashlib.sha1(raw.encode()).hexdigest()


def features(reqs):
    ts = sorted(r["ts"] for r in reqs)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    mean_gap = statistics.mean(gaps) if gaps else 0.0
    burst = (statistics.pstdev(gaps) / mean_gap) if mean_gap > 0 else 0.0
    paths = [r["path"].split("?")[0] for r in reqs]
    n = len(reqs)
    frac_404 = sum(1 for r in reqs if r.get("status") == 404) / n
    frac_sens = sum(1 for p in paths if SENSITIVE.search(p)) / n
    depth = statistics.mean(p.count("/") for p in paths)
    return {
        "n_req": float(n),
        "distinct_paths": float(len(set(paths))),
        "frac_404": frac_404,
        "frac_sensitive": frac_sens,
        "median_gap": statistics.median(gaps) if gaps else 0.0,
        "burstiness": burst,
        "mean_depth": depth,
    }


FEATS = ["n_req", "distinct_paths", "frac_404", "frac_sensitive",
         "median_gap", "burstiness", "mean_depth"]


def normalize(vectors):
    norm = {}
    for k in FEATS:
        vals = [v[k] for v in vectors.values()]
        lo, hi = min(vals), max(vals)
        rng = hi - lo
        for name, v in vectors.items():
            norm.setdefault(name, {})[k] = (v[k] - lo) / rng if rng else 0.0
    return norm


def dist(a, b):
    return math.sqrt(sum((a[k] - b[k]) ** 2 for k in FEATS))


def main():
    by, order = load()
    if not by:
        print("no labelled requests -- did run_gate1.sh capture anything?")
        return

    raw = {n: features(by[n]) for n in order}
    cfps = {n: client_fp(by[n]) for n in order}

    print("=" * 78)
    print("GATE 1 REPORT  (same client, different operator)")
    print("=" * 78)

    print("\nCLIENT-LEVEL FINGERPRINT (Gate-0 style) -- should COLLIDE:")
    for n in order:
        print(f"    {n:14s} client_fp={cfps[n][:12]}")
    n_client_fps = len(set(cfps.values()))
    print(f"  -> {n_client_fps} distinct client fingerprint(s) across {len(order)} operators"
          + ("  COLLISION (as intended)" if n_client_fps < len(by) else ""))

    print("\nBEHAVIORAL FEATURES:")
    hdr = "    {:14s}" + " {:>7}" * len(FEATS)
    print(hdr.format("segment", *[f[:7] for f in FEATS]))
    for n in order:
        row = raw[n]
        print(("    {:14s}" + " {:7.2f}" * len(FEATS)).format(n, *[row[k] for k in FEATS]))

    norm = normalize(raw)

    print("\nBEHAVIORAL DISTANCE MATRIX (lower = more similar):")
    print("    " + "".join(f"{n[:9]:>10}" for n in order))
    for a in order:
        cells = "".join(f"{dist(norm[a], norm[b]):10.2f}" for b in order)
        print(f"    {a[:14]:14s}{cells}")

    # nearest-neighbour re-identification
    print("\n" + "-" * 78)
    print("NEAREST-NEIGHBOUR RE-IDENTIFICATION")
    hits = 0
    for a in order:
        others = [(dist(norm[a], norm[b]), b) for b in order if b != a]
        others.sort()
        nn = others[0][1]
        ok = base(nn) == base(a)
        hits += ok
        print(f"    {a:14s} -> nearest = {nn:14s} {'SAME op  PASS' if ok else 'WRONG op  FAIL'}")
    acc = hits / len(order)

    # within vs cross operator separation margin
    within, cross = [], []
    seg = order
    for i, a in enumerate(seg):
        for b in seg[i + 1:]:
            d = dist(norm[a], norm[b])
            (within if base(a) == base(b) else cross).append(d)
    wm = statistics.mean(within) if within else float("nan")
    cm = statistics.mean(cross) if cross else float("nan")

    print("\n" + "=" * 78)
    print(f"re-identification accuracy : {hits}/{len(order)} = {acc:.0%}")
    print(f"avg within-operator distance: {wm:.2f}   (want LOW)")
    print(f"avg cross-operator distance : {cm:.2f}   (want HIGH)")
    margin = "GOOD" if (cm > wm * 1.5) else "WEAK"
    print(f"separation margin           : {margin}")
    print(f"VERDICT: {'PASS' if acc == 1.0 and cm > wm else 'PARTIAL' if acc >= 0.5 else 'FAIL'}")
    print("=" * 78)


if __name__ == "__main__":
    main()
