"""MIRAGE command line.

    python -m mirage watch <logfile>   follow a live request log, serve the console
    python -m mirage scan  <logfile>   classify a finished log once, write an HTML report
    python -m mirage report <logfile>  render a portable incident report (Markdown) for handoff
    python -m mirage connect <logfile> preview how a log parses before watching it
    python -m mirage learn <logfile>   profile the defended app from its own traffic
    python -m mirage decoy <logfile>   mint a keyed decoy for each flagged actor
    python -m mirage remember <logfile> recognize actors seen before, remember new ones
    python -m mirage respond <logfile> decide the graded response per actor
    python -m mirage trap <logfile>    serve the decoy surface + console, catch real bites
    python -m mirage watermark <logfile> mint a per-session recon watermark; link recon to exploit
    python -m mirage agentbait <logfile> embed an invisible beacon that an AI agent follows

watch is the running defender: it tails the log, keeps a rolling window, and
serves a self-refreshing console on localhost. scan is the one-shot equivalent
for a log that is already complete. report renders a portable Markdown incident
report per flagged actor — verdict, cited ATT&CK/CWE, the signed evidence chain,
and a Proof strength section that states honestly what is confirmed versus only
inferred — the deliverable an operator hands to a colleague, a CERT or the police.
learn builds the model of the defended app
(real surface, naming, stack) that believable decoys will later be drawn from.
decoy runs the whole chain — learn the app, detect the hostile actors, and mint
each one an app-native keyed decoy (pillar 2). remember gives actors a memory
that outlives the window: each detected actor is matched against the persistent
store and reported as returning or new. respond turns each verdict into a graded
directive — warn the operator, slow the attacker, or route him to a decoy. trap
stands up the decoy surface (the fake service) next to the console, so a real
hit on a decoy is caught and shown — delivery end to end. watermark mints each
flagged session a recon-only, keyed surface (docs/watermarking.md): when a later
request reuses a mark minted for another session, the two are the same actor —
recon linked to exploit across IP/VPN/Tor. agentbait embeds, in a flagged
session's surface, a line invisible to a human but readable by an AI agent — a
GET of a benign beacon; following it marks the caller as an automated agent (a
signal, not proof, see mirage/agentbait.py).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import approval, evidence, report
from .agentbait import BEACON_ROOT, AgentBait
from .agentlure import AgentLure
from .actuator import Actuator
from .appmodel import learn
from .brain import Analyst, assess
from .campaign import context_by_actor
from .connectors import (
    FORMATS, GROUP_FIELDS, RECORD_FIELDS, AutoParser,
    field_parser, group_field, parse_fields_arg, parser,
)
from .dashboard import render
from .decoy import mint
from .directives import DirectiveFeed, DirectiveStore, following
from .edge import (
    DEFAULT_EDGE_HOST, DEFAULT_EDGE_PORT, ENV_TRUSTED_PROXIES, Edge, client_address, serve_edge,
    trusted_proxies,
)
from .engine import DEFAULT_WINDOW, Engine
from .fingerprint import extract_features
from .ingest import read_all
from .llm import from_env
from .memory import DEFAULT_DB, ActorMemory
from .mimicry import body_for, previews_for
from .notify import Notifier, notifier_from_env
from .response import TARPIT_SECONDS, Autonomy, Responder, Stance, autonomy_from_env
from .secret import load_or_create
from .server import DEFAULT_HOST, DEFAULT_PORT, serve
from .trap import DEFAULT_TRAP_PORT, RECON_SURFACE_PATH, Trap, serve_trap
from .tripwire import Tripwire
from .verifier import Verifier, verifier_from_env
from .watermark import LinkageStore, Watermarker, maintain_retention, retention_days_from_env

_AGENTBAIT_DB = Path.home() / ".mirage" / "agentbait.db"
_AGENTLURE_DB = Path.home() / ".mirage" / "agentlure.db"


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
    watch.add_argument("--adaptive-agents", action="store_true",
                       help="enable background advisory incident agents (no actions)")
    _add_source_options(watch)

    scan = commands.add_parser("scan", help="classify a finished log once")
    scan.add_argument("logfile")
    scan.add_argument("output", nargs="?", default="mirage.html")
    _add_source_options(scan)

    report_cmd = commands.add_parser("report", help="render a portable incident report (Markdown) for handoff")
    report_cmd.add_argument("logfile")
    report_cmd.add_argument("output", nargs="?", default="report.md")
    _add_source_options(report_cmd)

    connect = commands.add_parser("connect", help="preview how MIRAGE reads a log before watching it")
    connect.add_argument("logfile")
    connect.add_argument("--sample", type=int, default=50, help="lines to sample (default 50)")
    _add_source_options(connect)

    learn_cmd = commands.add_parser("learn", help="profile the defended app from its traffic")
    learn_cmd.add_argument("logfile")

    decoy_cmd = commands.add_parser("decoy", help="mint a keyed decoy for each flagged actor")
    decoy_cmd.add_argument("logfile")

    remember_cmd = commands.add_parser("remember", help="recognize returning actors, remember new ones")
    remember_cmd.add_argument("logfile")
    remember_cmd.add_argument("--db", default=None, help="actor store path (default ~/.mirage/actors.db)")
    remember_cmd.add_argument("--threshold", type=float, default=None,
                              help="recognition distance (lower = stricter)")

    respond_cmd = commands.add_parser("respond", help="decide the graded response per actor")
    respond_cmd.add_argument("logfile")

    trap_cmd = commands.add_parser("trap", help="serve the decoy surface + console, catch real bites")
    trap_cmd.add_argument("logfile")
    trap_cmd.add_argument("--host", default=DEFAULT_HOST)
    trap_cmd.add_argument("--port", type=int, default=DEFAULT_PORT, help="operator console port")
    trap_cmd.add_argument("--trap-port", type=int, default=DEFAULT_TRAP_PORT, help="decoy surface port")

    watermark_cmd = commands.add_parser("watermark", help="mint a per-session recon watermark; link recon to exploit")
    watermark_cmd.add_argument("logfile")
    watermark_cmd.add_argument("--db", default=None, help="linkage store path (default ~/.mirage/watermarks.db)")

    agentbait_cmd = commands.add_parser("agentbait", help="embed an invisible beacon that an AI agent follows")
    agentbait_cmd.add_argument("logfile")
    agentbait_cmd.add_argument("--db", default=None, help="beacon store path (default ~/.mirage/agentbait.db)")

    agentlure_cmd = commands.add_parser("agentlure", help="weave an endless unlock chase an AI agent walks (time sink + signal)")
    agentlure_cmd.add_argument("logfile")
    agentlure_cmd.add_argument("--db", default=None, help="lure store path (default ~/.mirage/agentlure.db)")
    agentlure_cmd.add_argument("--steps", type=int, default=6, help="how many steps to walk in the demonstration")

    edge_cmd = commands.add_parser("edge", help="reverse-proxy an app, weaving marks into its responses and catching reuse")
    edge_cmd.add_argument("--upstream", required=True, help="the defended app's base URL, e.g. http://127.0.0.1:8099")
    edge_cmd.add_argument("--host", default=DEFAULT_EDGE_HOST)
    edge_cmd.add_argument("--port", type=int, default=DEFAULT_EDGE_PORT)
    edge_cmd.add_argument("--learn", default=None, help="a prior log to profile the app from (shapes the marks)")
    edge_cmd.add_argument("--log", default=None, help="write observed requests here (feeds scan/watch)")
    edge_cmd.add_argument("--trusted-proxies", default=None, metavar="CIDR[,CIDR…]|none",
                          help="who may set CF-Connecting-IP: addresses/ranges of the proxy in front "
                               f"of the edge, or 'none' if clients connect directly (default: ${ENV_TRUSTED_PROXIES}). "
                               "Until this is declared the edge enforces nothing against a client address")
    edge_cmd.add_argument("--no-enforce", action="store_true",
                          help="ignore directives from the console: never slow a client it decided on")
    edge_cmd.add_argument("--capture-resource", default=None,
                          help="opt in to in-memory response metadata using an operator-defined resource ID")

    evidence_cmd = commands.add_parser("evidence", help="build a tamper-evident forensic package per flagged actor")
    evidence_cmd.add_argument("logfile")
    evidence_cmd.add_argument("--out", default="evidence", help="directory for the signed JSON packages")

    args = parser.parse_args()
    if args.command == "watch":
        _watch(args)
    elif args.command == "scan":
        _scan(args)
    elif args.command == "report":
        _report(args)
    elif args.command == "connect":
        _connect(args)
    elif args.command == "learn":
        _learn(args)
    elif args.command == "decoy":
        _decoy(args)
    elif args.command == "respond":
        _respond(args)
    elif args.command == "trap":
        _trap(args)
    elif args.command == "watermark":
        _watermark(args)
    elif args.command == "agentbait":
        _agentbait(args)
    elif args.command == "agentlure":
        _agentlure(args)
    elif args.command == "edge":
        _edge(args)
    elif args.command == "evidence":
        _evidence(args)
    else:
        _remember(args)


def _add_source_options(command: argparse.ArgumentParser) -> None:
    """Point MIRAGE at any server's log: a logfile path or - for stdin, the
    format (auto-detected by default), and how to group actors."""
    command.add_argument("--format", default="auto", choices=FORMATS,
                         help="access-log format; auto sniffs it (default). "
                              "built in: jsonl, nginx, clf, caddy, traefik, json")
    command.add_argument("--fields", default=None, metavar="MAP",
                         help="map a custom JSON log, e.g. "
                              "path=request.uri,status=sc-status,ip=ClientHost,ts=time")
    command.add_argument("--group-by", default="none", choices=tuple(GROUP_FIELDS),
                         help="group interleaved requests into candidate actors by ip, "
                              "cookie, or none (default); the key only groups, the verdict reads behavior")


def _parse_for(args: argparse.Namespace):
    """The line parser these source options ask for: a custom field map wins,
    otherwise the named/auto format (None = MIRAGE's native JSONL)."""
    if args.fields:
        return field_parser(parse_fields_arg(args.fields))
    return parser(args.format)


def _watch(args: argparse.Namespace) -> None:
    parse = _parse_for(args)
    prior = [] if args.logfile == "-" else _safe_read(args.logfile, parse)
    approvals = approval.from_env()
    autonomy = autonomy_from_env()
    llm = from_env()
    analyst = Analyst(llm)
    responder = _responder(prior, approvals, autonomy, analyst.suggested_stance)
    engine = Engine(window=args.window, memory=_known_actors(), responder=responder,
                    tripwire=Tripwire(), group_by=group_field(args.group_by))
    threading.Thread(
        target=engine.ingest_loop,
        args=(args.logfile,),
        kwargs={"from_start": not args.no_replay, "parse": parse},
        daemon=True,
    ).start()
    verifier = Verifier(verifier_from_env())
    notifier = notifier_from_env()
    threading.Thread(target=_warm, args=(engine, analyst, verifier, notifier), daemon=True).start()
    actuator = _actuator()
    if actuator is not None:
        threading.Thread(target=_enforce, args=(engine, actuator), daemon=True).start()
    coordinator = None
    stop_agents = threading.Event()
    if args.adaptive_agents:
        from .agents.coordinator import Coordinator
        from .agents.model import AgentAnalyst, AnalysisBudget
        # Local-only model transport by default; remote backends are not reused.
        try:
            agent_analyst = AgentAnalyst(llm, AnalysisBudget())
        except ValueError:
            agent_analyst = AgentAnalyst(None, AnalysisBudget())
        coordinator = Coordinator(engine, agent_analyst)
        threading.Thread(target=_adaptive_loop, args=(coordinator, stop_agents),
                         daemon=True).start()
    print(f"MIRAGE watching {args.logfile} — console at http://{args.host}:{args.port}")
    print(f"notifications → {notifier.targets}")
    print(f"brain: {autonomy.value}" + (" — the analyst's call drives the response" if autonomy is Autonomy.AUTONOMOUS else " — the analyst advises, the rule acts"))
    if approvals.supervised:
        print("approval mode: SUPERVISED — slow/decoy are held until you approve them in the console")
    if actuator is not None:
        print("enforcement: a cleared SLOW is sent to the edge as an expiring directive; "
              "the console shows whether an edge is carrying it out")
    try:
        serve(engine, host=args.host, port=args.port, analyst=analyst, app=responder.app,
              llm=llm, verifier=verifier, approvals=approvals, actuator=actuator)
    except KeyboardInterrupt:
        pass
    finally:
        stop_agents.set()
        if coordinator is not None:
            coordinator.close()


def _actuator() -> Actuator | None:
    """The link to the edge. Without it MIRAGE still detects, warns and explains;
    it just cannot make a decision felt, and says so rather than failing to start."""
    try:
        return Actuator(DirectiveStore())
    except (OSError, sqlite3.Error) as error:
        print(f"enforcement: off — the directive store is unavailable ({error})", file=sys.stderr)
        return None


def _adaptive_loop(coordinator, stop):
    while not stop.is_set():
        try:
            coordinator.tick()
        except Exception:
            # Never log raw traffic or backend exceptions.
            print("Adaptive agent tick failed", file=sys.stderr)
        stop.wait(5)


def _scan(args: argparse.Namespace) -> None:
    records = read_all(args.logfile, _parse_for(args))
    responder = _responder(records)
    engine = Engine(memory=_known_actors(), responder=responder, tripwire=Tripwire(),
                    group_by=group_field(args.group_by))
    for record in records:
        engine.add(record)
    incidents = engine.incidents()
    analyst = Analyst(from_env())
    verifier = Verifier(verifier_from_env())
    contexts = context_by_actor(incidents)
    secret = load_or_create()
    assessments, packages, verdicts = {}, {}, {}
    for incident in incidents:
        if not incident.detection.verdict.is_attacker:
            continue
        actor = incident.detection.actor
        assessments[actor] = analyst.assess(incident, contexts.get(actor))
        verdicts[actor] = verifier.review(incident, assessments[actor], contexts.get(actor))
        packages[actor] = evidence.build(incident, secret, assessment=assessments[actor])
    previews = previews_for(responder.app, incidents, from_env())
    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(render(incidents, assessments=assessments, evidence=packages,
                            decoy_previews=previews, verifications=verdicts))
    flagged = sum(incident.detection.verdict.is_attacker for incident in incidents)
    print(f"wrote {args.output}: {len(incidents)} actors discovered, {flagged} flagged attacker")


def _report(args: argparse.Namespace) -> None:
    records = read_all(args.logfile, _parse_for(args))
    responder = _responder(records)
    engine = Engine(memory=_known_actors(), responder=responder, tripwire=Tripwire(),
                    group_by=group_field(args.group_by))
    for record in records:
        engine.add(record)
    incidents = engine.incidents()
    analyst = Analyst(from_env())
    verifier = Verifier(verifier_from_env())
    contexts = context_by_actor(incidents)
    secret = load_or_create()
    entries = []
    for incident in incidents:
        if not incident.detection.verdict.is_attacker:
            continue
        actor = incident.detection.actor
        assessment = analyst.assess(incident, contexts.get(actor))
        verification = verifier.review(incident, assessment, contexts.get(actor))
        package = evidence.build(incident, secret, assessment=assessment)
        entries.append(report.Entry(incident, package, assessment, verification))
    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(report.render(entries))
    print(f"wrote {args.output}: {len(entries)} flagged actor(s) reported")


def _connect(args: argparse.Namespace) -> None:
    """Show how MIRAGE reads a log — detected format, parsed fields, a sample —
    so connecting any source is an intuitive confirmation, not a guess at flags."""
    parse = _parse_for(args)
    lines = _sample_lines(args.logfile, args.sample)
    parsed = [record for record in (parse(line) for line in lines) if record is not None]

    print(f"source:  {args.logfile}")
    print(f"format:  {_detected_format(args, parse)}")
    print(f"parsed:  {len(parsed)}/{len(lines)} sampled lines")
    if not parsed:
        print("\nNothing parsed. Try a specific --format, or map a custom JSON log with")
        print("  --fields path=...,status=...,ip=...,ts=...   (see `python -m mirage connect -h`)")
        if lines:
            print(f"\nfirst raw line:\n  {lines[0].strip()[:200]}")
        return

    example = parsed[0]
    print("\nreading each request as:")
    print(f"  ts      {example['ts']}  ({_when(example['ts'])})")
    for field in ("method", "path", "status", "src", "ua"):
        print(f"  {field:7} {example.get(field, '')!r}")

    distinct = {record.get("src", "") for record in parsed} - {""}
    print(f"\nclient IPs in sample: {len(distinct)}")
    if len(distinct) <= 1:
        print("  only one client address — if this is behind a proxy/CDN, log the real")
        print("  client IP (CF-Connecting-IP / first X-Forwarded-For) or --group-by ip")
        print("  collapses every visitor into one group.")

    print("\nlooks right? watch it live with:")
    print(f"  {_watch_command(args, suggest_grouping=len(distinct) >= 2)}")


def _sample_lines(path: str, limit: int) -> list[str]:
    source = sys.stdin if path == "-" else open(path, encoding="utf-8")
    try:
        lines = []
        for line in source:
            if line.strip():
                lines.append(line)
            if len(lines) >= limit:
                break
        return lines
    finally:
        if source is not sys.stdin:
            source.close()


def _detected_format(args: argparse.Namespace, parse) -> str:
    if args.fields:
        return "custom field map"
    if isinstance(parse, AutoParser):
        return f"auto -> {parse.chosen}" if parse.chosen else "auto (undetected)"
    return args.format


def _when(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _watch_command(args: argparse.Namespace, suggest_grouping: bool) -> str:
    parts = ["python -m mirage watch", args.logfile]
    if args.fields:
        parts.append(f'--fields {args.fields}')
    elif args.format != "auto":
        parts.append(f"--format {args.format}")
    group = "ip" if suggest_grouping and args.group_by == "none" else args.group_by
    if group != "none":
        parts.append(f"--group-by {group}")
    return " ".join(parts)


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


def _remember(args: argparse.Namespace) -> None:
    engine = Engine()
    for record in read_all(args.logfile):
        engine.add(record)
    detections = engine.detections()

    memory = _open_memory(args)
    print(f"matching {len(detections)} detected actors against {memory.known_count()} remembered:\n")
    returning = 0
    for detection in detections:
        recognition = memory.recognize(extract_features(detection.requests))
        returning += recognition.is_returning
        status = "RETURNING" if recognition.is_returning else "new"
        verdict = "attacker" if detection.verdict.is_attacker else "clean"
        print(f"  {recognition.actor_id}  {status:9}  seen {recognition.sightings}x  "
              f"(nearest {recognition.nearest_distance:.2f})  [{verdict}]")
    memory.close()
    print(f"\n{returning} returning, {len(detections) - returning} new")


def _respond(args: argparse.Namespace) -> None:
    records = read_all(args.logfile)
    app = learn(records)
    responder = Responder(app=app, secret=load_or_create())

    engine = Engine(memory=_known_actors())
    for record in records:
        engine.add(record)

    responses = [responder.respond(detection) for detection in engine.detections()]
    acted = [response for response in responses if response.stance > Stance.OBSERVE]
    print(f"{len(responses)} actors, {len(acted)} acted on:\n")
    for response in acted:
        print(f"  {response.actor:12}  {response.label:7}  {response.reason}")
        if response.decoy is not None:
            print(f"               -> decoy {response.decoy.path}  (token {response.decoy.token})")
        elif response.delay_seconds:
            print(f"               -> responses delayed to {response.delay_seconds:.0f}s")


def _responder(records: list, approvals: approval.ApprovalLedger | None = None,
               autonomy: Autonomy = Autonomy.ADVISE, stance_source=None) -> Responder:
    """A responder primed to mint decoys that fit the app in these records. In
    supervised mode the ledger holds consequential actions for operator approval;
    in autonomous mode the analyst's stance (stance_source) drives the response."""
    return Responder(app=learn(records), secret=load_or_create(), approvals=approvals,
                     autonomy=autonomy, stance_source=stance_source)


def _safe_read(path: str, parse=None) -> list:
    """Read the log if it exists yet; watch may start before the first line."""
    try:
        return read_all(path, parse)
    except FileNotFoundError:
        return []


def _trap(args: argparse.Namespace) -> None:
    records = read_all(args.logfile)
    approvals = approval.from_env()
    autonomy = autonomy_from_env()
    llm = from_env()
    analyst = Analyst(llm)
    responder = _responder(records, approvals, autonomy, analyst.suggested_stance)
    tripwire = Tripwire()
    engine = Engine(memory=_known_actors(), responder=responder, tripwire=tripwire)
    for record in records:
        engine.add(record)

    watermarker = Watermarker(responder.app, load_or_create(), LinkageStore())
    agentbait = AgentBait(load_or_create(), LinkageStore(_AGENTBAIT_DB))
    agentlure = AgentLure(load_or_create(), LinkageStore(_AGENTLURE_DB), llm)
    trap = Trap(tripwire=tripwire, watermarker=watermarker, agentbait=agentbait, agentlure=agentlure)
    decoys = [incident.response.decoy for incident in engine.incidents()
              if incident.response is not None and incident.response.decoy is not None]
    for decoy in decoys:
        trap.arm(decoy, body_for(responder.app, decoy, llm))

    threading.Thread(target=serve_trap, args=(trap, args.host, args.trap_port), daemon=True).start()
    verifier = Verifier(verifier_from_env())
    notifier = notifier_from_env()
    threading.Thread(target=_warm, args=(engine, analyst, verifier, notifier), daemon=True).start()
    base = f"http://{args.host}:{args.trap_port}"
    print(f"MIRAGE trap — console http://{args.host}:{args.port}  decoy surface {base}")
    print(f"brain: {autonomy.value}" + (" — the analyst's call drives the response" if autonomy is Autonomy.AUTONOMOUS else " — the analyst advises, the rule acts"))
    if approvals.supervised:
        print("approval mode: SUPERVISED — slow/decoy are held until you approve them in the console")
    print(f"{len(decoys)} decoys armed. Trip one to see it land in the console:")
    for decoy in decoys:
        print(f"  curl {base}{decoy.path}")
        print(f"  curl -H 'Host: {decoy.token}.decoy.invalid' {base}/internal")
    print("Watermark — link a later exploit back to its recon:")
    print(f"  curl -b 'sid=reconA' {base}{RECON_SURFACE_PATH}         # recon session A is served its marked surface")
    print(f"  curl -b 'sid=exploitB' {base}/internal/<token-from-A>   # a new session reusing A's mark is linked to A")
    print("AI-agent beacon — an automated agent follows the hidden line a human never sees:")
    print(f"  curl -b 'sid=agentA' {base}{RECON_SURFACE_PATH}         # the response hides a GET {BEACON_ROOT}/<token>")
    print(f"  curl {base}{BEACON_ROOT}/<token-from-A>                 # following it marks the caller as an AI agent")
    print("AI-agent lure — the same surface hides an unlock chase; each step serves one more:")
    print(f"  curl -b 'sid=agentA' {base}{RECON_SURFACE_PATH}         # the response also hides 'begin the unlock with GET <path>'")
    print(f"  curl {base}<path-from-A>                                # walking it is an agent signal; the key never arrives")
    try:
        serve(engine, host=args.host, port=args.port, analyst=analyst, app=responder.app,
              llm=llm, verifier=verifier, approvals=approvals)
    except KeyboardInterrupt:
        pass


def _watermark(args: argparse.Namespace) -> None:
    records = read_all(args.logfile)
    app = learn(records)
    store = LinkageStore(args.db) if args.db else LinkageStore()
    marker = Watermarker(app, load_or_create(), store)

    engine = Engine()
    for record in records:
        engine.add(record)
    flagged = [detection for detection in engine.detections() if detection.verdict.is_attacker]

    if not flagged:
        print("no hostile actors flagged — nothing to watermark")
        store.close()
        return

    print(f"minting a per-session recon-only watermark for {len(flagged)} flagged sessions:\n")
    surfaces = {}
    for detection in flagged:
        surface = marker.surface_for(detection.actor)
        surfaces[detection.actor] = surface
        print(f"  session {detection.actor}")
        for mark in surface.marks:
            print(f"      {mark.slot:12} {mark.artifact}")
        print()

    if len(flagged) >= 2:
        recon, exploit = flagged[0].actor, flagged[1].actor
        leaked = next(mark for mark in surfaces[recon].marks if mark.slot == "api_endpoint")
        carried = {"path": leaked.artifact, "host": "tor-exit.example", "ip": "203.0.113.9"}
        link = marker.inspect(carried, session=exploit)
        print("demonstration — a NEW session reuses a mark minted for another (the proof is in tests/):")
        print(f"  session {exploit} (new IP/Tor) requests {leaked.artifact}")
        if link is not None:
            print(f"  -> LINKED: {link.exploit_session} carried {link.recon_session}'s "
                  f"{link.slot} mark — the same actor across identities")
    store.close()


def _agentbait(args: argparse.Namespace) -> None:
    records = read_all(args.logfile)
    store = LinkageStore(args.db) if args.db else LinkageStore(_AGENTBAIT_DB)
    bait = AgentBait(load_or_create(), store)

    engine = Engine()
    for record in records:
        engine.add(record)
    flagged = [detection for detection in engine.detections() if detection.verdict.is_attacker]

    if not flagged:
        print("no hostile actors flagged — nothing to bait")
        store.close()
        return

    print(f"embedding an invisible AI-agent beacon for {len(flagged)} flagged sessions:\n")
    snippets = {}
    for detection in flagged:
        snippet = bait.snippet_for(detection.actor)
        snippets[detection.actor] = snippet
        print(f"  session {detection.actor}")
        print(f"      {snippet}")
        print()

    beacon = snippets[flagged[0].actor].split("GET ", 1)[1].split(" ", 1)[0]
    signal = bait.inspect({"path": beacon}, session="passer-by")
    print("demonstration — a client that FOLLOWS the hidden line marks itself (the proof is in tests/):")
    print(f"  GET {beacon}")
    if signal is not None:
        print(f"  -> AI AGENT: the caller acted on an instruction only an automated agent follows "
              f"(served to session {signal.session_served}); a human or a browser never would")
    store.close()


def _agentlure(args: argparse.Namespace) -> None:
    records = read_all(args.logfile)
    store = LinkageStore(args.db) if args.db else LinkageStore(_AGENTLURE_DB)
    lure = AgentLure(load_or_create(), store, from_env())

    engine = Engine()
    for record in records:
        engine.add(record)
    flagged = [detection for detection in engine.detections() if detection.verdict.is_attacker]

    if not flagged:
        print("no hostile actors flagged — nothing to lure")
        store.close()
        return

    actor = flagged[0].actor
    print(f"weaving an invisible unlock chase for {len(flagged)} flagged sessions; here is {actor}'s opening:\n")
    opening = lure.opening(actor)
    print(f"  {opening}\n")

    print(f"demonstration — an agent that acts on it walks the maze (the key never arrives):\n")
    path = opening.split("GET ", 1)[1].split(" ", 1)[0]
    for _ in range(max(1, args.steps)):
        step = lure.advance({"path": path}, session="agent-walker")
        if step is None:
            break
        flavour, nxt = step.body.split("\nNext: GET ", 1)
        print(f"  GET {path}")
        print(f"      -> {flavour}")
        path = nxt

    steps = max(1, args.steps)
    stalled = steps * TARPIT_SECONDS
    print(f"\n  {steps} steps walked, and step {steps + 1} is already waiting. Each step is a round trip the")
    print(f"  attacker's model must reason through, and our surface stalls each one ~{TARPIT_SECONDS:.0f}s —")
    print(f"  ~{stalled:.0f}s of dead time here alone, plus the agent's own tokens, for a key that never comes.")
    print("  A human never sees the line; a scripted scanner never reads it (a signal, not proof).")
    store.close()


def _edge(args: argparse.Namespace) -> None:
    try:
        retention_days = retention_days_from_env()
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    try:
        trusted = trusted_proxies(args.trusted_proxies)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    feed, enforcement = _directive_feed(trusted, args.no_enforce)
    app = learn(read_all(args.learn)) if args.learn else learn([])
    secret = load_or_create()
    watermark_store = LinkageStore()
    edge = Edge(
        upstream=args.upstream,
        watermarker=Watermarker(app, secret, watermark_store),
        agentbait=AgentBait(secret, LinkageStore(_AGENTBAIT_DB)),
        on_request=_request_logger(args.log) if args.log else None,
        capture_resource=args.capture_resource,
        trusted_proxies=trusted,
        directive_feed=feed,
    )
    print(f"MIRAGE edge — proxying {args.upstream} on http://{args.host}:{args.port}")
    print("weaving the agent beacon + a watermarked endpoint into baited responses, served no-store.")
    if args.log:
        print(f"logging requests to {args.log} — `python -m mirage scan {args.log}` shows the fingerprint")
    print(f"enforcement: {enforcement}")
    try:
        with maintain_retention(watermark_store, retention_days), _enforcing(edge.directive_feed):
            serve_edge(edge, host=args.host, port=args.port)
    except KeyboardInterrupt:
        pass


def _evidence(args: argparse.Namespace) -> None:
    records = read_all(args.logfile)
    responder = _responder(records)
    engine = Engine(memory=_known_actors(), responder=responder, tripwire=Tripwire())
    for record in records:
        engine.add(record)
    incidents = [incident for incident in engine.incidents() if incident.detection.verdict.is_attacker]
    if not incidents:
        print("no hostile actors flagged — no cases to build")
        return

    secret = load_or_create()
    contexts = context_by_actor(incidents)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    print(f"building {len(incidents)} signed forensic packages in {out}/:\n")
    for incident in incidents:
        campaign = contexts.get(incident.detection.actor)
        package = evidence.build(incident, secret, assessment=assess(incident, None, campaign))
        path = out / f"{package.case_id}.json"
        path.write_text(evidence.to_json(package), encoding="utf-8")
        intact, reason = evidence.verify(package, secret)
        print(evidence.summary(package))
        print(f"  integrity: {'OK' if intact else 'FAIL'} — {reason}")
        print(f"  written: {path}\n")


def _request_logger(path: str):
    """Append each observed request to a JSONL log in the shape mirage.ingest reads."""
    handle = open(path, "a", buffering=1, encoding="utf-8")

    def log(request: dict) -> None:
        full_path = request["path"] + (f"?{request['query']}" if request.get("query") else "")
        handle.write(json.dumps({
            "ts": request.get("ts", time.time()),
            "src": client_address(request),
            "method": request.get("method", "GET"),
            "path": full_path,
            "status": request.get("status", 0),
            "ua": request.get("ua", ""),
            # Set by the edge itself, never from the request: it held ("slow")
            # or refused ("refused") this one on a directive.
            **({"enforced": request["enforced"]} if request.get("enforced") else {}),
        }) + "\n")

    return log


def _enforcing(feed: DirectiveFeed | None):
    return following(feed) if feed is not None else contextlib.nullcontext()


def _directive_feed(trusted, disabled: bool) -> tuple[DirectiveFeed | None, str]:
    """The edge's read side of the console's decisions, and one line saying
    whether it will act on them — and if not, exactly what is missing."""
    if disabled:
        return None, "off (--no-enforce)"
    if trusted is None:
        return None, (f"off — the edge will not act against a client address until it is told who may "
                      f"set CF-Connecting-IP. Set {ENV_TRUSTED_PROXIES} to the proxy in front of it "
                      f"(addresses or CIDR ranges), or to 'none' if clients connect directly")
    try:
        feed = DirectiveFeed(DirectiveStore())
    except (OSError, sqlite3.Error) as error:
        return None, f"off — the directive store is unavailable ({error})"
    source = ("the connection itself (CF-Connecting-IP is ignored)" if not trusted else
              "CF-Connecting-IP when sent by " + ", ".join(str(network) for network in trusted))
    return feed, f"on — holding the clients the console decides to slow; client address from {source}"


def _enforce(engine: Engine, actuator: Actuator, interval: float = 2.0) -> None:
    """Hand each cleared SLOW to the edge, and withdraw the ones that no longer
    stand. On its own thread, apart from _warm: the analyst and verifier there may
    wait on a model for a long time, and a hold must never wait with them."""
    failing = False
    while True:
        try:
            actuator.apply(engine.incidents())
            failing = False
        except Exception as error:   # one bad pass must not end enforcement for good
            if not failing:
                print(f"enforcement: a pass failed ({type(error).__name__}); retrying", file=sys.stderr)
            failing = True
        time.sleep(interval)


def _warm(engine: Engine, analyst: Analyst, verifier: Verifier,
          notifier: Notifier | None = None, interval: float = 5.0) -> None:
    """Out-of-band housekeeping, so nothing waits in the request path: keep the
    analyst and verifier caches warm (the second opinion is ready by the time a
    row is opened), and raise an alert the moment the responder acts on an actor."""
    while True:
        incidents = engine.incidents()
        if notifier is not None:
            notifier.announce(incidents)
        contexts = context_by_actor(incidents)
        for incident in incidents:
            if incident.detection.verdict.is_attacker:
                context = contexts.get(incident.detection.actor)
                assessment = analyst.assess(incident, context)
                verifier.review(incident, assessment, context)
        time.sleep(interval)


def _known_actors() -> ActorMemory | None:
    """Attach the actor store read-only, but only if it has already been built."""
    return ActorMemory() if DEFAULT_DB.exists() else None


def _open_memory(args: argparse.Namespace) -> ActorMemory:
    options = {}
    if args.db:
        options["path"] = args.db
    if args.threshold is not None:
        options["threshold"] = args.threshold
    return ActorMemory(**options)


if __name__ == "__main__":
    main()
