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
    python -m mirage close <path>      close a path at the edge for everyone, for a limited time
    python -m mirage reopen <path>     reopen it now
    python -m mirage closures          list what is closed (and --history: what was)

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
import os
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
from .approval import Mode as ApprovalMode
from .answers import Answer
from .attribution import follow
from .holes import HoleWatch, find as find_holes
from .skeptic import PATIENCE_SECONDS, Skeptic
from .models import Assignments, defined_models, remember_assignment, remembered_assignments
from .closures import DEFAULT_MINUTES, MAX_MINUTES, Announcer, ClosureRefused, Closures, Outcome
from .mode import ModeSwitch, OperatingMode, remember_mode, remembered_mode, starting_mode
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
from .spend import ENV_CALLS, ENV_TOKENS, meter_from_env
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

    close_cmd = commands.add_parser("close", help="close a path at the edge for a limited time: 503 for "
                                                  "everyone, or only for one attacker (--attacker)")
    close_cmd.add_argument("path", help="the path to close, e.g. /api/orders (no query string)")
    close_cmd.add_argument("--subtree", action="store_true",
                           help="also close everything beneath the path (/admin and /admin/…)")
    close_cmd.add_argument("--minutes", type=float, default=DEFAULT_MINUTES,
                           help=f"how long it stays closed (default {DEFAULT_MINUTES}, at most {MAX_MINUTES}); "
                                "closing again extends it")
    close_cmd.add_argument("--reason", default="closed by the operator (command line)",
                           help="why — shown in the console and kept in the history")
    close_cmd.add_argument("--attacker", action="append", default=None, metavar="ADDRESS[,ADDRESS…]",
                           help="close it only to this attacker: name his addresses (repeat, or separate "
                                "with commas); everyone else keeps using the path, and addresses MIRAGE "
                                "later links to him are added. Needs an edge that knows client addresses")
    close_cmd.add_argument("--propose", action="store_true",
                           help="do not close it: file a proposal the operator decides in the console")

    reopen_cmd = commands.add_parser("reopen", help="reopen a closed path now")
    reopen_cmd.add_argument("path", nargs="?", default=None)
    reopen_cmd.add_argument("--all", action="store_true", help="reopen every closed path at once")
    reopen_cmd.add_argument("--attacker", default=None, metavar="ADDRESS",
                            help="reopen only the closure that names this address (all of that attacker's)")

    closures_cmd = commands.add_parser("closures", help="list the paths closed at the edge right now")
    closures_cmd.add_argument("--history", action="store_true",
                              help="also show recent closures, holds, reopenings and expiries")

    holes_cmd = commands.add_parser("holes", help="list the holes attackers found in a log: requests of "
                                                  "theirs the app visibly acted on (needs a log written by the edge)")
    holes_cmd.add_argument("logfile")
    _add_source_options(holes_cmd)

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
    elif args.command == "close":
        _close(args)
    elif args.command == "reopen":
        _reopen(args)
    elif args.command == "closures":
        _closures(args)
    elif args.command == "holes":
        _holes(args)
    else:
        _remember(args)


def _holes(args: argparse.Namespace) -> None:
    records = read_all(args.logfile, _parse_for(args))
    engine = Engine(window=max(DEFAULT_WINDOW, len(records)), group_by=group_field(args.group_by))
    for record in records:
        engine.add(record)
    found = find_holes(engine.incidents())
    if not found:
        print("no hole found: no flagged session got an answer that shows the app acted on its request")
        if not any("bytes" in record for record in records):
            print("(this log says nothing about the app's answers — only a log written by the edge does)")
        return
    for hole in found:
        print(f"{'CONFIRMED' if hole.confirmed else 'suspected'}  {hole.path}  —  {hole.reason}")
        who = f"from {', '.join(hole.addresses)}" if hole.addresses else "no address a closure may name"
        print(f"           found by {', '.join(hole.actors)} ({who})")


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
    verifier_llm = verifier_from_env()
    verifier = Verifier(verifier_llm)
    notifier = notifier_from_env()
    store = _directive_store()
    actuator = Actuator(store) if store is not None else None
    closes_everyone = _agent_closes_everyone()
    closures = Closures(store, agent_closes_everyone=closes_everyone) if store is not None else None
    skeptic = Skeptic(patience=_second_look_wait())
    hole_watch = HoleWatch(closures, notifier.tell, skeptic=skeptic) if closures is not None else None
    # Which model does which job: defined by the environment, assigned in the console.
    defined, unusable = defined_models(llm, verifier_llm)
    # Every question to a model goes past one meter: counted per job, and no more
    # than the hour's allowance — reaching it is announced like any other alert.
    meter = meter_from_env(on_limit=lambda message: notifier.tell(message, "model_limit"))
    models = Assignments(defined, problems=unusable, remembered=_remembered_models(store),
                         remember=(lambda role, name: remember_assignment(store, role, name))
                         if store is not None else None, meter=meter)

    def apply(mode: OperatingMode) -> None:
        _apply_mode(mode, approvals=approvals, responder=responder, analyst=analyst, verifier=verifier,
                    llm=llm, verifier_llm=verifier_llm, closures=closures, skeptic=skeptic, models=models)

    switch = ModeSwitch(starting_mode(_remembered_mode(store), models.available),
                        model_available=models.available, apply=apply, agent_closes_everyone=closes_everyone,
                        remember=(lambda mode: remember_mode(store, mode)) if store is not None else None)
    # A job given to another model in the console takes effect at once — under the mode in force.
    models.changed = lambda role: switch.with_current(
        lambda mode: _assign_models(mode, models.model_for, analyst=analyst, verifier=verifier,
                                    skeptic=skeptic, only=role))
    threading.Thread(target=_warm, args=(engine, analyst, verifier, notifier), daemon=True).start()
    if actuator is not None:
        threading.Thread(target=_enforce, args=(engine, actuator), daemon=True).start()
    if closures is not None:
        threading.Thread(target=_announce, args=(Announcer(closures, notifier.tell),), daemon=True).start()
        threading.Thread(target=_tend_closures, args=(engine, closures, hole_watch), daemon=True).start()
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
        threading.Thread(target=_adaptive_loop,
                         args=(coordinator, stop_agents,
                               lambda: switch.current is not OperatingMode.DETERMINISTIC),
                         daemon=True).start()
    print(f"MIRAGE watching {args.logfile} — console at http://{args.host}:{args.port}")
    print(f"notifications → {notifier.targets}")
    summary = next(choice.summary for choice in switch.choices() if choice.mode is switch.current)
    print(f"mode: {switch.current.value.upper()} — {summary} (switch it in the console)")
    print(f"models: {models.summary()} (reassign them on the console's Models page)")
    for problem in unusable:
        print(f"models: {problem}")
    if models.available:
        print(f"models: at most {meter.max_calls} questions and {meter.max_tokens} tokens an hour, all jobs "
              f"together ({ENV_CALLS}, {ENV_TOKENS}); past that the rules decide and you are told")
    if actuator is not None:
        print("enforcement: a cleared SLOW is sent to the edge as an expiring directive; "
              "the console shows whether an edge is carrying it out")
    if closures is not None:
        print("holes: an attacker's request the app visibly acted on is asked about — the path is closed "
              "to him without asking only in the Autonomous mode, and never for everyone")
    try:
        serve(engine, host=args.host, port=args.port, analyst=analyst, app=responder.app,
              llm=llm, verifier=verifier, approvals=approvals, actuator=actuator, closures=closures,
              switch=switch, notifier=notifier, holes=hole_watch, models=models)
    except KeyboardInterrupt:
        pass
    finally:
        stop_agents.set()
        if coordinator is not None:
            coordinator.close()


def _directive_store() -> DirectiveStore | None:
    """The link to the edge. Without it MIRAGE still detects, warns and explains;
    it just cannot make a decision felt, and says so rather than failing to start."""
    try:
        return DirectiveStore()
    except (OSError, sqlite3.Error) as error:
        print(f"enforcement: off — the directive store is unavailable ({error})", file=sys.stderr)
        return None


def _closures_or_exit() -> tuple[DirectiveStore, Closures]:
    try:
        store = DirectiveStore()
    except (OSError, sqlite3.Error) as error:
        raise SystemExit(f"the directive store is unavailable ({error})") from None
    return store, Closures(store)


def _utc(moment: float) -> str:
    return time.strftime("%H:%M:%S UTC", time.gmtime(moment))


def _describe(closure) -> str:
    scope = "and everything beneath it" if closure.subtree else "this exact path"
    if closure.addresses:
        return (f"{closure.path}  ({scope}) — 503 for one attacker ({', '.join(closure.addresses)}) "
                f"until {_utc(closure.until)}; everyone else is unaffected")
    return f"{closure.path}  ({scope}) — 503 for everyone until {_utc(closure.until)}"


def _enforcement_note(closures: Closures, for_attacker: bool = False) -> str:
    if closures.enforced(for_attacker):
        return "an edge is enforcing it now."
    if for_attacker and closures.enforced():
        return ("WARNING: the edge is not acting on client addresses — nothing is closed to this attacker "
                "until the edge is told who may report one (edge --trusted-proxies, or MIRAGE_TRUSTED_PROXIES).")
    return ("WARNING: no MIRAGE edge is reading directives — nothing is closed until one runs "
            "(python -m mirage edge …).")


def _agent_closes_everyone(env=os.environ) -> bool:
    """MIRAGE_AGENT_CLOSES=everyone lets an acting agent close a path for every
    client; by default it may close one only to the attacker."""
    return env.get("MIRAGE_AGENT_CLOSES", "").strip().lower() == "everyone"


def _tend_closures(engine: Engine, closures: Closures, holes: HoleWatch, interval: float = 2.0) -> None:
    """Every two seconds: ask about any hole an attacker has just found
    (mirage.holes), then keep each attacker's closure on all of him — an address
    newly attributed to him is added for the time it has left (mirage.attribution)."""
    failing: set[str] = set()

    def attempt(what: str, step) -> None:
        try:                         # one bad pass must not end it; what is closed stands as it is
            step()
            failing.discard(what)
        except Exception as error:
            if what not in failing:
                print(f"closures: {what} failed ({type(error).__name__}); retrying", file=sys.stderr)
            failing.add(what)

    while True:
        seen: list = []
        attempt("reading the traffic", lambda: seen.extend(engine.incidents()))
        attempt("looking for a hole an attacker found", lambda: holes.poll(seen))
        attempt("following an attacker", lambda: follow(closures, seen))
        # A closure waiting on the second look should not also wait out the interval.
        time.sleep(min(interval, 0.25) if holes.pending() else interval)


def _close(args: argparse.Namespace) -> None:
    store, closures = _closures_or_exit()
    addresses = " ".join(args.attacker or [])
    if args.propose:
        try:
            asked = closures.request(args.path, subtree=args.subtree, minutes=args.minutes,
                                     reason=args.reason, by="command line", addresses=addresses)
        except ValueError as error:
            raise SystemExit(f"not proposed: {error}") from None
        finally:
            store.close()
        print({Outcome.PROPOSED: "proposed — nothing is closed; decide it in the console (Close / Dismiss)",
               Outcome.CLOSED: "closed — the operator had already approved closing this path",
               Outcome.OVERRULED: "left alone — the operator reopened or dismissed this path within the last day",
               Outcome.REFUSED: "refused — too many proposals or closures are open"}[asked.outcome])
        return
    try:
        closure = closures.close(args.path, subtree=args.subtree, minutes=args.minutes, reason=args.reason,
                                 addresses=addresses)
        note = _enforcement_note(closures, bool(closure.addresses))
    except (ValueError, ClosureRefused) as error:
        raise SystemExit(f"not closed: {error}") from None
    finally:
        store.close()
    print(f"closed  {_describe(closure)}")
    print(note)
    print(f"reopen with: python -m mirage reopen {closure.path}"
          + (f" --attacker {closure.addresses[0]}" if closure.addresses else ""))


def _reopen(args: argparse.Namespace) -> None:
    if not args.all and args.path is None:
        raise SystemExit("give a path to reopen, or --all")
    store, closures = _closures_or_exit()
    try:
        reason = "reopened by the operator (command line)"
        lifted = closures.reopen_all(reason) if args.all else closures.reopen(args.path, reason, args.attacker)
    finally:
        store.close()
    if args.all:
        print(f"reopened {lifted} closure(s)")
    else:
        print(f"reopened {args.path}" if lifted else f"{args.path} was not closed")


def _closures(args: argparse.Namespace) -> None:
    store, closures = _closures_or_exit()
    try:
        active = closures.active()
        if not active:
            print("no path is closed.")
        for closure in active:
            print(f"closed  {_describe(closure)}" + (f"  — {closure.reason}" if closure.reason else ""))
        for for_attacker in sorted({bool(closure.addresses) for closure in active}):
            print(("to an attacker: " if for_attacker else "for everyone: ") + _enforcement_note(closures, for_attacker))
        for proposal in closures.proposals():
            what = ("reopened by the operator — an agent will not close it again on its own"
                    if proposal.state.value == "reopened" else
                    f"proposed by {proposal.by} — waiting for the operator: {proposal.reason}")
            whom = f" (to one attacker: {', '.join(proposal.addresses)})" if proposal.addresses else ""
            print(f"open    {proposal.path}{whom}  — {what}")
        if args.history:
            print("\nrecent (newest first):")
            for event in store.history():
                why = f"  — {event.reason}" if event.reason else ""
                print(f"  {_utc(event.at)}  {event.action:<8} {event.kind:<13} {event.target}{why}")
    finally:
        store.close()


def _metered():
    """The meter for a command that runs once over a log: the same hourly limits
    as `watch` (mirage.spend), and reaching one is said on stderr."""
    return meter_from_env(on_limit=lambda message: print(message, file=sys.stderr))


def _second_look_wait(env=os.environ) -> float:
    """How long, in the autonomous mode, a closure waits for the second agent's
    verdict before the rule's own check decides (MIRAGE_SECOND_LOOK_WAIT, seconds;
    0 = never wait; at most five minutes)."""
    try:
        seconds = float(str(env.get("MIRAGE_SECOND_LOOK_WAIT", "")).strip())
    except ValueError:
        return PATIENCE_SECONDS
    if seconds != seconds:                 # not a number
        return PATIENCE_SECONDS
    return min(max(seconds, 0.0), 300.0)


def _remembered_models(store) -> dict[str, str]:
    if store is None:
        return {}
    try:
        return remembered_assignments(store)
    except sqlite3.Error:
        return {}


def _assign_models(mode: OperatingMode, model_for, *, analyst, verifier, skeptic=None,
                   only: str | None = None) -> None:
    """Hand each job its model — or, in the deterministic mode, none. `only`:
    just the job that changed, so the others keep what they have already written."""
    thinking = mode is not OperatingMode.DETERMINISTIC

    def pick(role: str):
        return model_for(role) if thinking else None
    if only in (None, "analyst"):
        analyst.use(pick("analyst"))
    if only in (None, "verifier"):
        verifier.use(pick("verifier"))
    if skeptic is not None and only in (None, "second_look", "fix"):
        # The second look at a finding, and the fix written for it.
        skeptic.use(pick("second_look"), pick("fix"))


def _apply_mode(mode: OperatingMode, *, approvals, responder, analyst, verifier, llm, verifier_llm,
                closures, skeptic=None, models=None) -> None:
    """One switch, set everywhere at once (see mirage.mode):

      deterministic  the rule decides and acts; no model is called; no agent closes a path
      advisor        the rule proposes with the model's advice beside it; the operator approves
      autonomous     the model's call drives the response and an agent may close a path
    """
    approvals.set_mode(ApprovalMode.SUPERVISED if mode is OperatingMode.ADVISOR else ApprovalMode.AUTO)
    responder.autonomy = Autonomy.AUTONOMOUS if mode is OperatingMode.AUTONOMOUS else Autonomy.ADVISE
    # Without a registry (a caller that has only the two backends): the verifier's
    # model takes both second opinions, the main one everything else.
    fixed = {"analyst": llm, "verifier": verifier_llm, "second_look": verifier_llm, "fix": llm}
    _assign_models(mode, models.model_for if models is not None else fixed.get,
                   analyst=analyst, verifier=verifier, skeptic=skeptic)
    if closures is not None:
        closures.agent_may_act = mode is OperatingMode.AUTONOMOUS


def _remembered_mode(store) -> OperatingMode | None:
    if store is None:
        return None
    try:
        return remembered_mode(store)
    except sqlite3.Error:
        return None


def _announce(announcer: Announcer, interval: float = 1.0) -> None:
    """Tell the operator about every path closed, proposed or reopened — read
    from the store, so it holds whoever did it and from whichever process."""
    while True:
        try:
            announcer.poll()
        except Exception:   # the store was briefly unavailable; say it on the next pass
            pass
        time.sleep(interval)


def _adaptive_loop(coordinator, stop, enabled=lambda: True):
    while not stop.is_set():
        try:
            if enabled():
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
    meter = _metered()
    analyst = Analyst(meter.bound(from_env(), "analyst"))
    verifier = Verifier(meter.bound(verifier_from_env(), "verifier"))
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
    previews = previews_for(responder.app, incidents, meter.bound(from_env(), "decoy"))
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
    meter = _metered()
    analyst = Analyst(meter.bound(from_env(), "analyst"))
    verifier = Verifier(meter.bound(verifier_from_env(), "verifier"))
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

    llm = _metered().bound(from_env(), "decoy")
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
    notifier = notifier_from_env()
    # The lure asks a model once per step an attacker walks, so here too every
    # question goes past the meter (mirage.spend).
    meter = meter_from_env(on_limit=lambda message: notifier.tell(message, "model_limit"))
    analyst = Analyst(meter.bound(llm, "analyst"))
    responder = _responder(records, approvals, autonomy, analyst.suggested_stance)
    tripwire = Tripwire()
    engine = Engine(memory=_known_actors(), responder=responder, tripwire=tripwire)
    for record in records:
        engine.add(record)

    watermarker = Watermarker(responder.app, load_or_create(), LinkageStore())
    agentbait = AgentBait(load_or_create(), LinkageStore(_AGENTBAIT_DB))
    agentlure = AgentLure(load_or_create(), LinkageStore(_AGENTLURE_DB), meter.bound(llm, "lure"))
    trap = Trap(tripwire=tripwire, watermarker=watermarker, agentbait=agentbait, agentlure=agentlure)
    decoys = [incident.response.decoy for incident in engine.incidents()
              if incident.response is not None and incident.response.decoy is not None]
    for decoy in decoys:
        trap.arm(decoy, body_for(responder.app, decoy, meter.bound(llm, "decoy")))

    threading.Thread(target=serve_trap, args=(trap, args.host, args.trap_port), daemon=True).start()
    verifier = Verifier(meter.bound(verifier_from_env(), "verifier"))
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
              llm=meter.bound(llm, "decoy"), verifier=verifier, approvals=approvals)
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
    lure = AgentLure(load_or_create(), store, _metered().bound(from_env(), "lure"))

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
    for line in enforcement:
        print(f"enforcement: {line}")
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
            # Set by the edge itself, never from the request: on a directive it held
            # this one ("slow"), refused it ("refused"), or the path was closed ("blocked").
            **({"enforced": request["enforced"]} if request.get("enforced") else {}),
            # What the app answered: body size, time taken, names of tell-tale patterns
            # (mirage.answers) — never the body itself.
            **(request["answer"].fields() if isinstance(request.get("answer"), Answer) else {}),
        }) + "\n")

    return log


def _enforcing(feed: DirectiveFeed | None):
    return following(feed) if feed is not None else contextlib.nullcontext()


def _directive_feed(trusted, disabled: bool,
                    open_store=DirectiveStore) -> tuple[DirectiveFeed | None, list[str]]:
    """The edge's read side of the console's decisions, and a line per kind of
    decision saying whether it will act on it — and if not, exactly what is missing.

    Closing a path needs nothing more than the shared file. Slowing a client
    needs to know who the client is, so it also needs the trust declaration."""
    if disabled:
        return None, ["off (--no-enforce)"]
    try:
        store = open_store()
    except (OSError, sqlite3.Error) as error:
        return None, [f"off — the directive store is unavailable ({error})"]
    lines = ["closing paths — on (python -m mirage close <path>, or the console)"]
    if trusted is None:
        lines.append(f"slowing clients — off: the edge will not act against a client address until it "
                     f"is told who may set CF-Connecting-IP. Set {ENV_TRUSTED_PROXIES} to the proxy in "
                     f"front of it (addresses or CIDR ranges), or to 'none' if clients connect directly")
    else:
        source = ("the connection itself (CF-Connecting-IP is ignored)" if not trusted else
                  "CF-Connecting-IP when sent by " + ", ".join(str(network) for network in trusted))
        lines.append(f"slowing clients — on; client address from {source}")
    return DirectiveFeed(store, slows=trusted is not None), lines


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
