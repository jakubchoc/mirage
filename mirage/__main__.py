"""MIRAGE command line.

    python -m mirage watch <logfile>   follow a live request log, serve the console
    python -m mirage scan  <logfile>   classify a finished log once, write an HTML report
    python -m mirage learn <logfile>   profile the defended app from its own traffic
    python -m mirage decoy <logfile>   mint a keyed decoy for each flagged actor

watch is the running defender: it tails the log, keeps a rolling window, and
serves a self-refreshing console on localhost. scan is the one-shot equivalent
for a log that is already complete. learn builds the model of the defended app
(real surface, naming, stack) that believable decoys will later be drawn from.
decoy runs the whole chain — learn the app, detect the hostile actors, and mint
each one an app-native keyed decoy (pillar 2).
"""
from __future__ import annotations

import argparse
import threading

from .appmodel import learn
from .dashboard import render
from .decoy import mint
from .engine import DEFAULT_WINDOW, Engine
from .ingest import read_all
from .llm import from_env
from .mimicry import body_for
from .secret import load_or_create
from .server import DEFAULT_HOST, DEFAULT_PORT, serve


def main() -> None:
    parser = argparse.ArgumentParser(prog="mirage", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    watch = commands.add_parser("watch", help="follow a live log and serve the console")
    watch.add_argument("logfile")
    watch.add_argument("--host", default=DEFAULT_HOST)
    watch.add_argument("--port", type=int, default=DEFAULT_PORT)
    watch.add_argument("--window", type=int, default=DEFAULT_WINDOW,
                       help="max requests kept in the rolling window")
    watch.add_argument("--no-replay", action="store_true",
                       help="only watch new lines, do not replay existing log")

    scan = commands.add_parser("scan", help="classify a finished log once")
    scan.add_argument("logfile")
    scan.add_argument("output", nargs="?", default="mirage.html")

    learn_cmd = commands.add_parser("learn", help="profile the defended app from its traffic")
    learn_cmd.add_argument("logfile")

    decoy_cmd = commands.add_parser("decoy", help="mint a keyed decoy for each flagged actor")
    decoy_cmd.add_argument("logfile")

    args = parser.parse_args()
    if args.command == "watch":
        _watch(args)
    elif args.command == "scan":
        _scan(args)
    elif args.command == "learn":
        _learn(args)
    else:
        _decoy(args)


def _watch(args: argparse.Namespace) -> None:
    engine = Engine(window=args.window)
    ingest = threading.Thread(
        target=engine.ingest_loop,
        args=(args.logfile,),
        kwargs={"from_start": not args.no_replay},
        daemon=True,
    )
    ingest.start()
    print(f"MIRAGE watching {args.logfile} — console at http://{args.host}:{args.port}")
    try:
        serve(engine, host=args.host, port=args.port)
    except KeyboardInterrupt:
        pass


def _scan(args: argparse.Namespace) -> None:
    engine = Engine()
    for record in read_all(args.logfile):
        engine.add(record)
    detections = engine.detections()
    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(render(detections))
    flagged = sum(detection.verdict.is_attacker for detection in detections)
    print(f"wrote {args.output}: {len(detections)} actors discovered, {flagged} flagged attacker")


def _learn(args: argparse.Namespace) -> None:
    print(learn(read_all(args.logfile)).summary())


def _decoy(args: argparse.Namespace) -> None:
    records = read_all(args.logfile)
    app = learn(records)
    secret = load_or_create()

    engine = Engine()
    for record in records:
        engine.add(record)
    flagged = [detection for detection in engine.detections() if detection.verdict.is_attacker]

    if not flagged:
        print("no hostile actors flagged — no decoys minted")
        return

    llm = from_env()
    source = f"LLM ({llm.model})" if llm else "deterministic fallback"
    print(f"minting decoys for {len(flagged)} flagged actors — content via {source}:\n")
    for detection in flagged:
        decoy = mint(app, detection.actor, secret)
        print(f"  {decoy.summary()}")
        for line in body_for(app, decoy, llm).splitlines():
            print(f"      {line}")
        print()


if __name__ == "__main__":
    main()
