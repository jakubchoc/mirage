"""Render current incidents as a small HTML console — the defender's live view.

Laid out like ARTEX's console: a left sidebar with grouped, icon-led navigation
and a main area with one table row per candidate actor the engine recovered from
the stream — verdict, confidence, mode, the graded response we took, and a few
behavioral stats. Each flagged actor's row expands to the whole story: why we
flagged him, that we warned, slowed and lured him, and what the decoy then
revealed about his real origin. The "and here is why" is the point — a defender
explains, a block list does not.

Theme tokens, grouped sidebar, Lucide icons and the shadcn table are matched to
ARTEX so the two consoles read as red/blue siblings. Self-contained: no icon
font, no CDN, works offline.
"""
from __future__ import annotations

import html
import statistics
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import quote

from .actuator import Enforcement
from .closures import State as ProposalState
from .directives import HOLD_MARKS
from .campaign import correlate, labels_by_actor
from .fingerprint import SENSITIVE_PATH, Request
from .incident import Incident
from .response import Stance
from .tripwire import Touch
from .skeptic import Review
from .models import View as ModelsView, label_of

if TYPE_CHECKING:
    from .actuator import Outcome
    from .brain import Assessment
    from .evidence import EvidencePackage
    from .verifier import Verification

_COLUMNS = 9

# (title, icon, href) — href None: not built yet.
_NAV = (
    ("Defense", (("Detections", "shield-alert", "/"), ("Vulnerabilities", "shield-x", "/vulnerabilities"),
                 ("App model", "globe", None))),
    ("System", (("Models", "brain", "/models"), ("Settings", "settings-2", None))),
)

# Lucide icon inner paths (viewBox 0 0 24 24, stroke) — the same icons ARTEX
# imports from lucide-react, inlined so the console has no dependencies.
_ICONS = {
    "shield-x": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6'
                'a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5'
                'a1 1 0 0 1 1 1z"/><path d="m14.5 9.5-5 5"/><path d="m9.5 9.5 5 5"/>',
    "shield-alert": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6'
                    'a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5'
                    'a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    "globe": '<circle cx="12" cy="12" r="10"/>'
             '<path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
    "brain": '<path d="M12 5a3 3 0 1 0-5.997.125 4 4 0 0 0-2.526 5.77 4 4 0 0 0 .556 6.588A4 4 0 1 0 12 18Z"/>'
             '<path d="M12 5a3 3 0 1 1 5.997.125 4 4 0 0 1 2.526 5.77 4 4 0 0 1-.556 6.588A4 4 0 1 1 12 18Z"/>'
             '<path d="M15 13a4.5 4.5 0 0 1-3-4 4.5 4.5 0 0 1-3 4"/>'
             '<path d="M17.599 6.5a3 3 0 0 0 .399-1.375"/><path d="M6.003 5.125A3 3 0 0 0 6.401 6.5"/>'
             '<path d="M3.477 10.896a4 4 0 0 1 .585-.396"/><path d="M19.938 10.5a4 4 0 0 1 .585.396"/>'
             '<path d="M6 18a4 4 0 0 1-1.967-.516"/><path d="M19.967 17.484A4 4 0 0 1 18 18"/>',
    "settings-2": '<path d="M20 7h-9"/><path d="M14 17H5"/>'
                  '<circle cx="17" cy="17" r="3"/><circle cx="7" cy="7" r="3"/>',
    "chevron": '<path d="m9 18 6-6-6-6"/>',
    "shield": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6'
              'a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5'
              'a1 1 0 0 1 1 1z"/>',
    "list-checks": '<path d="m3 17 2 2 4-4"/><path d="m3 7 2 2 4-4"/><path d="M13 6h8"/>'
                   '<path d="M13 12h8"/><path d="M13 18h8"/>',
    "user-check": '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/>'
                  '<polyline points="16 11 18 13 22 9"/>',
    "zap": '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    "lock": '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    "rotate-ccw": '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>',
    "search": '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    "crosshair": '<circle cx="12" cy="12" r="10"/><line x1="22" x2="18" y1="12" y2="12"/>'
                 '<line x1="6" x2="2" y1="12" y2="12"/><line x1="12" x2="12" y1="6" y2="2"/>'
                 '<line x1="12" x2="12" y1="22" y2="18"/>',
    "eye": '<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>',
    "file-text": '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/>'
                 '<path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/>',
}


def _section(icon: str, title: str, body: str) -> str:
    """A titled section card — ARTEX's shadcn pattern: an icon + a plain,
    sentence-case title over the card's content, the separation carried by the
    card chrome itself (rounded, a hairline ring), not a heavy rule."""
    return (f'<div class="section"><div class="section-title">{_icon(icon)}'
            f'<span>{html.escape(title)}</span></div>{body}</div>')

_STANCE_CLASS = {Stance.WARN: "warn", Stance.SLOW: "slow", Stance.DECOY: "decoy"}


@dataclass(frozen=True)
class Posture:
    """How this running MIRAGE is set to act — shown at the top of the console in
    words the operator can check against what he then sees happen."""
    supervised: bool                      # False: acts on its own; True: asks first
    edge_enforcing: bool | None = None    # an edge is slowing clients; None: not known yet
    edge_closing: bool | None = None      # an edge is closing paths; None: not known
    mode: str | None = None               # the operating mode (mirage.mode), when it is switchable here
    choices: tuple = ()                   # mirage.mode.Choice for each mode, in order
    models_limited: str = ""              # "others" / "all": the hour's model allowance is used (mirage.spend)


@dataclass(frozen=True)
class ClosedPath:
    """One path the edge is answering with 503 for everyone — and what that did."""
    path: str
    subtree: bool
    reason: str
    since: float
    until: float
    enforced: bool        # an edge is reading directives right now
    turned_away: int = 0  # requests refused on it since it was closed (in the window)
    addresses: int = 0    # ... from this many client addresses
    attacker: tuple[str, ...] = ()   # empty: closed for everyone; else the one attacker's addresses
    group: str = ""                  # ... and the id of his closure


def render(incidents: list[Incident], refresh_seconds: int = 0,
           assessments: dict[str, Assessment] | None = None,
           evidence: dict[str, EvidencePackage] | None = None,
           decoy_previews: dict[str, tuple[str, str]] | None = None,
           verifications: dict[str, Verification] | None = None,
           live: bool = False, approvals: list | None = None,
           enforcement: dict[str, Outcome] | None = None, csrf_token: str = "",
           posture: Posture | None = None, closed: list[ClosedPath] | None = None,
           proposals: list | None = None, looks: dict | None = None) -> str:
    assessments = assessments or {}
    enforcement = enforcement or {}
    evidence = evidence or {}
    decoy_previews = decoy_previews or {}
    verifications = verifications or {}
    flagged = sum(incident.detection.verdict.is_attacker for incident in incidents)
    campaigns = correlate(incidents)
    campaign_of = labels_by_actor(campaigns)
    rows = "".join(
        _incident(incident, index, assessments.get(incident.detection.actor),
                  campaign_of.get(incident.detection.actor),
                  evidence.get(incident.detection.actor),
                  decoy_previews.get(incident.detection.actor),
                  verifications.get(incident.detection.actor), live,
                  enforcement.get(incident.detection.actor))
        for index, incident in enumerate(incidents)
    ) or _empty()
    refresh = f'<meta http-equiv="refresh" content="{refresh_seconds}">' if refresh_seconds else ""
    waiting = len(closed or []) + len(proposals or [])
    body = _DETECTIONS.format(
        rows=rows, approvals=_approvals_banner(approvals or [], csrf_token),
        posture=_posture_bar(posture, csrf_token),
        proposals=_proposals_panel(proposals or [], csrf_token, looks),
        closures=_closures_panel(closed or [], csrf_token))
    return _PAGE.format(
        refresh=refresh, nav=_nav("Detections", live, {"Vulnerabilities": waiting}),
        title="Detections", tagline="Behavior → verdict → graded response → decoy intel → analyst.",
        toolbar=f'{_campaign_pill(campaigns)}<span class="count"><b>{flagged}</b> / {len(incidents)} flagged</span>',
        body=body)


@dataclass(frozen=True)
class Probe:
    """One hostile actor seen on a path — how the hole was found."""
    actor: str
    source: str
    mode: str
    requests: int
    first: float
    last: float
    samples: tuple[str, ...] = ()
    statuses: tuple[int, ...] = ()
    # What the app's answers to those requests looked like (mirage.answers) — sizes,
    # times and names of patterns only; MIRAGE never stores a response body.
    answered: int = 0                # how many of the requests the app answered
    largest: int = 0                 # bytes
    slowest_ms: float = 0.0
    signs: tuple[str, ...] = ()      # in the console's words: "database error text", ...


@dataclass(frozen=True)
class Finding:
    """One path that is closed, proposed for closing, reopened, or was closed earlier."""
    path: str
    subtree: bool
    status: str                 # closed | proposed | reopened | earlier
    reason: str = ""
    by: str = ""
    since: float = 0.0
    until: float = 0.0
    enforced: bool = False
    turned_away: int = 0
    addresses: int = 0
    proposal_id: str = ""
    minutes: float = 0.0
    attacker: tuple[str, ...] = ()   # empty: for everyone; else the one attacker's addresses
    group: str = ""
    last_event: str = ""        # earlier: "expired" | "revoked"
    probes: tuple[Probe, ...] = ()
    fix: tuple[str, ...] = ()
    references: tuple[tuple[str, str], ...] = ()   # (label, url)
    look: Review | None = None  # the second look at the finding, when MIRAGE itself found it


def render_vulnerabilities(findings: list[Finding], csrf_token: str = "",
                           posture: Posture | None = None, refresh_seconds: int = 0) -> str:
    """The paths MIRAGE closed or wants closed: what, why, how it was found, what
    the closure did, how to fix it — and the button that undoes or decides it."""
    live = [finding for finding in findings if finding.status != "earlier"]
    earlier = [finding for finding in findings if finding.status == "earlier"]
    cards = "".join(_finding(finding, csrf_token) for finding in live) or (
        '<div class="vuln-empty">Nothing is closed and nothing is proposed. A path appears here when '
        'you close one (<code>python -m mirage close &lt;path&gt;</code>) or an agent asks to.</div>')
    if earlier:
        cards += ('<div class="vuln-section">Earlier</div>'
                  + "".join(_finding(finding, csrf_token) for finding in earlier))
    refresh = f'<meta http-equiv="refresh" content="{refresh_seconds}">' if refresh_seconds else ""
    return _PAGE.format(
        refresh=refresh, nav=_nav("Vulnerabilities", True, {"Vulnerabilities": len(live)}),
        title="Vulnerabilities",
        tagline="Paths closed or proposed for closing — how each was found, and how to fix it.",
        toolbar=f'<span class="count"><b>{len(live)}</b> open matter(s)</span>',
        body=(f'<div class="wrap">{_posture_bar(posture, csrf_token, switchable=False)}'
              f'{_stats(findings)}{cards}</div>'))


_BACK_MODELS = '<input type="hidden" name="back" value="/models">'


def render_models(view: ModelsView, csrf_token: str = "", asking: bool = True,
                  posture: Posture | None = None, refresh_seconds: int = 0) -> str:
    """Which model does which job. The page chooses among the models the
    environment defines — it has no field for an address or a key, and is never
    given a key to show (mirage.models)."""
    token = f'<input type="hidden" name="csrf" value="{html.escape(csrf_token, quote=True)}">'
    if view.models:
        body = _jobs_panel(view, token, asking) + _spend_panel(view) + _models_panel(view, token)
    else:
        body = ('<div class="vuln-empty">No model is configured, so MIRAGE runs on its rules alone. Define one '
                'in the environment of <code>watch</code> — <code>MIRAGE_LLM_BASE</code> and '
                '<code>MIRAGE_LLM_MODEL</code> — and it appears here.</div>')
    ignored = "".join(
        f'<div class="clos"><span class="badge pending">Ignored</span>'
        f'<span class="clos-txt">{html.escape(problem)}</span></div>' for problem in view.problems)
    if ignored:
        body += (f'<div class="closures"><div class="clos-head">{_icon("shield-alert")}Set, but not usable</div>'
                 f'{ignored}</div>')
    body += ('<div class="vuln-note">A model is defined in the environment of the <code>watch</code> process — '
             '<code>MIRAGE_LLM_*</code>, <code>MIRAGE_VERIFIER_*</code>, and <code>MIRAGE_MODEL_&lt;NAME&gt;_BASE</code> / '
             '<code>_MODEL</code> / <code>_KEY</code> for any further one — and read when it starts. This page only '
             'chooses among them: it cannot add a model, change an address, or show a key. <b>Test</b> sends the '
             'model one short question. What a model is sent is numbers and words from MIRAGE\'s own lists — '
             'no request path, address or text an attacker wrote; the one exception is the fix writer, which is '
             'given a route and its parameter names when your visitors use them too. The edge asks no model; '
             '<code>trap</code> is a separate process and reads <code>MIRAGE_LLM_*</code> itself.</div>')
    refresh = f'<meta http-equiv="refresh" content="{refresh_seconds}">' if refresh_seconds else ""
    return _PAGE.format(
        refresh=refresh, nav=_nav("Models", True), title="Models",
        tagline="Which model does which job — you choose among the models your configuration defines.",
        toolbar=f'<span class="count"><b>{len(view.models)}</b> model(s) defined</span>',
        body=f'<div class="wrap">{_posture_bar(posture, csrf_token, switchable=False)}{body}</div>')


def _jobs_panel(view: ModelsView, token: str, asking: bool) -> str:
    rows = []
    for role in view.roles:
        buttons = "".join(f'<button name="model" value="{html.escape(other, quote=True)}">'
                          f'Use {html.escape(other)}</button>' for other in role.others)
        note = f'<span class="clos-effect">{html.escape(role.note)}</span>' if role.note else ""
        rows.append(
            f'<form class="clos" method="post" action="/models/assign" data-job="{html.escape(role.key, quote=True)}">'
            f'{token}{_BACK_MODELS}<input type="hidden" name="role" value="{html.escape(role.key, quote=True)}">'
            f'<span class="clos-txt"><b>{html.escape(role.label)}</b> '
            f'<span class="badge {"ok" if asking else "neutral"}">{html.escape(role.assigned or "")}</span> '
            f'<code>{html.escape(role.model_id)}</code>'
            f'<span class="clos-effect">{html.escape(role.what)}</span>{note}</span>{buttons}</form>')
    idle = "" if asking else (
        '<div class="clos"><span class="badge neutral">Not asked now</span><span class="clos-txt">The Deterministic '
        'mode asks no model. What you choose here takes effect when you switch to Advisor or Autonomous.'
        '</span></div>')
    return (f'<div class="closures"><div class="clos-head">{_icon("list-checks")}Who does what</div>'
            f'{idle}{"".join(rows)}</div>')


def _spend_panel(view: ModelsView) -> str:
    """What has been asked this hour, against the limit — so the bill is never a
    surprise, and a model that has stopped being asked is never a silent one."""
    spend = view.spend
    if spend is None:
        return ""
    minutes = max(1, round(spend.resets_in / 60))
    if spend.limited == "all":
        badge = '<span class="badge pending">Limit reached</span>'
        meaning = f"No model is asked for about {minutes} min. Until then MIRAGE decides by its rules alone."
    elif spend.limited == "others":
        badge = '<span class="badge pending">Second look only</span>'
        meaning = (f"The {max(0, spend.max_calls - spend.calls):,} questions left this hour are kept for the second "
                   f"look at a hole; the other jobs fall back to the rules for about {minutes} min.")
    else:
        badge = '<span class="badge ok">Within the limit</span>'
        meaning = f"The count starts again in about {minutes} min."
    rows = [f'<div class="clos" data-spend="total">{badge}<span class="clos-txt"><b>{spend.calls:,}</b> of '
            f'{spend.max_calls:,} questions and <b>{spend.tokens:,}</b> of {spend.max_tokens:,} tokens used this '
            f'hour<span class="clos-effect">{html.escape(meaning)}</span></span></div>']
    for job in spend.jobs:
        bits = [f"{job.calls:,} question(s)",
                f"{job.tokens_in:,} tokens in, {job.tokens_out:,} out" + (" (partly estimated)" if job.estimated else "")]
        if job.unanswered:
            bits.append(f"{job.unanswered:,} without a usable answer")
        if job.refused:
            bits.append(f"{job.refused:,} not asked because of the limit")
        rows.append(f'<div class="clos" data-spend="{html.escape(job.job, quote=True)}"><span class="clos-txt">'
                    f'<b>{html.escape(label_of(job.job))}</b> {html.escape(" · ".join(bits))}</span></div>')
    if not spend.jobs:
        rows.append('<div class="clos"><span class="clos-txt">No model has been asked this hour.</span></div>')
    rows.append(
        f'<div class="clos"><span class="clos-txt"><span class="clos-effect">Since this <code>watch</code> started: '
        f'{spend.total_calls:,} question(s), {spend.total_tokens:,} tokens. The limits are '
        f'<code>MIRAGE_MODEL_CALLS_PER_HOUR</code> and <code>MIRAGE_MODEL_TOKENS_PER_HOUR</code> in its environment; '
        f'the last {spend.kept:,} questions of an hour are kept for the second look at a hole, so a flood of '
        f'flagged actors cannot use them up first. Past a limit a job gets no answer and the rules decide — and '
        f'you are told.</span></span></div>')
    return (f'<div class="closures"><div class="clos-head">{_icon("zap")}Asked this hour</div>'
            f'{"".join(rows)}</div>')


def _models_panel(view: ModelsView, token: str) -> str:
    rows = []
    for model in view.models:
        if model.testing:
            state = '<span class="badge pending">Testing…</span>'
        elif model.check is None:
            state = '<span class="badge neutral">Not tested</span>'
        elif model.check.ok:
            state = (f'<span class="badge ok">Answered</span> a test in {_took(model.check.seconds * 1000)} '
                     f'at {_clock(model.check.at)} UTC')
        else:
            state = (f'<span class="badge pending">No answer</span> to a test at {_clock(model.check.at)} UTC, '
                     f'after {model.check.seconds:.1f} s')
        name = html.escape(model.name, quote=True)
        rows.append(
            f'<form class="clos" method="post" action="/models/test" data-model="{name}">{token}{_BACK_MODELS}'
            f'<input type="hidden" name="model" value="{name}">'
            f'<span class="clos-txt"><b>{name}</b> <code>{html.escape(model.model_id)}</code> at '
            f'<code>{html.escape(model.where)}</code> · {"key set" if model.has_key else "no key"} · defined by '
            f'<code>{html.escape(model.source)}</code>'
            f'{" · asked through " + html.escape(model.speaks) if model.speaks else ""}'
            f'{" · effort " + html.escape(model.effort) if model.effort else ""}'
            f'<span class="clos-effect">Does: {html.escape(", ".join(model.jobs) or "nothing at the moment")}</span>'
            f'<span class="clos-effect">{state}</span></span>'
            f'<button{" disabled" if model.testing else ""}>Test</button></form>')
    return (f'<div class="closures"><div class="clos-head">{_icon("brain")}Defined models ({len(view.models)})</div>'
            f'{"".join(rows)}</div>')


def _stats(findings: list[Finding]) -> str:
    """The page at a glance: how many paths are closed, wait on the operator,
    were reopened by him, or are history."""
    count = lambda status: sum(finding.status == status for finding in findings)
    cells = (("Closed now", count("closed"), "lock", ""), ("Waiting for you", count("proposed"), "clock", "amber"),
             ("Reopened by you", count("reopened"), "rotate-ccw", ""), ("Earlier", count("earlier"), "file-text", ""))
    return '<div class="stats">' + "".join(
        f'<div class="stat {tone if value else ""}"><div class="stat-label">{label}</div>'
        f'<div class="stat-value">{_icon(icon)}<span>{value}</span></div></div>'
        for label, value, icon, tone in cells) + '</div>'


_VULN_STATE = {"closed": "Closed", "proposed": "Proposed — waiting for you",
               "reopened": "Reopened by you", "earlier": "Open again"}
_BACK_VULN = '<input type="hidden" name="back" value="/vulnerabilities">'


def _finding(finding: Finding, csrf_token: str) -> str:
    scope = " and everything beneath it" if finding.subtree else ""
    token = f'<input type="hidden" name="csrf" value="{html.escape(csrf_token, quote=True)}">'
    proposal = f'<input type="hidden" name="id" value="{html.escape(finding.proposal_id, quote=True)}">'
    if finding.status == "closed":
        if finding.enforced:
            state = (f'<span class="badge closed">{"Closed to the attacker" if finding.attacker else "Closed"}'
                     f'</span><span class="vuln-until">until {_clock(finding.until)} UTC · enforced by the edge</span>')
        else:
            missing = ("no edge is acting on client addresses" if finding.attacker
                       else "no edge is reading directives")
            state = (f'<span class="badge pending">Not in effect</span><span class="vuln-until">closed until '
                     f'{_clock(finding.until)} UTC · NOT enforced: {missing}</span>')
        buttons = (f'<form method="post" action="/reopen">{token}{_BACK_VULN}'
                   f'<input type="hidden" name="path" value="{html.escape(finding.path, quote=True)}">'
                   f'{_reach_field(finding.attacker, finding.group)}'
                   f'<button>{_icon("rotate-ccw")}Reopen now</button></form>')
    elif finding.status in ("proposed", "reopened"):
        tone = "pending" if finding.status == "proposed" else "neutral"
        state = f'<span class="badge {tone}">{_VULN_STATE[finding.status]}</span>'
        verb = "Close it" if finding.status == "proposed" else "Close again"
        buttons = (f'<form method="post">{token}{_BACK_VULN}{proposal}'
                   f'{_close_buttons(verb, finding.minutes, bool(finding.attacker))}'
                   f'<button formaction="/closures/dismiss">Dismiss</button></form>')
    else:
        state = (f'<span class="vuln-until">Open again — {html.escape(finding.last_event)} at '
                 f'{_clock(finding.since)} UTC</span>')
        buttons = ""
    why = html.escape(finding.reason) if finding.reason else "no reason was given"
    if finding.by:
        why += f' <span class="vuln-by">— {html.escape(finding.by)}</span>'
    rows = [("Why", why), ("How it was found", _probes(finding.probes))]
    if finding.look is not None:
        rows.append(("Second look", _second_look(finding.look, finding.status == "closed")))
    if finding.attacker and finding.status != "earlier":
        rows.append(("Closed to", f"one attacker — {_his(finding.attacker)}. Everyone else keeps using "
                                  f"the path. An address MIRAGE later links to him is added; one it has "
                                  f"not linked yet gets through."))
    elif finding.status == "closed":
        rows.append(("Closed to", "everyone — nobody reaches this path while it is closed."))
    if finding.status == "closed":
        effect = (f"turned away {finding.turned_away} request(s) from {finding.addresses} address(es) "
                  f"since {_clock(finding.since)} UTC" if finding.turned_away else
                  f"nothing has asked for it since {_clock(finding.since)} UTC")
        if not finding.enforced:
            effect = ("nothing — this path is still open to him until a MIRAGE edge that knows client "
                      "addresses is running" if finding.attacker else
                      "nothing — this path is still open until a MIRAGE edge is running")
        rows.append(("What the closure did", effect))
    elif finding.status == "proposed":
        whom = "for this attacker only" if finding.attacker else "for everyone"
        rows.append(("What will happen", f"nothing until you decide. Close it and the edge answers this "
                                         f"path with 503 {whom} for {finding.minutes:g} minutes; "
                                         f"you can reopen it at once."))
    elif finding.status == "reopened":
        rows.append(("What will happen", "nothing. An agent will not close this path again on its own "
                                         "for a day; it can only ask."))
    if finding.status != "earlier":
        fixes = "".join(f"<li>{html.escape(line)}</li>" for line in finding.fix)
        refs = " ".join(f'<a class="ref" href="{html.escape(url, quote=True)}" rel="noreferrer">'
                        f'{html.escape(label)}</a>' for label, url in finding.references)
        if finding.look is not None and finding.look.fix:
            rows.append(("Suggested fix",
                         f'<div class="vuln-fix" style="white-space:pre-line">{html.escape(finding.look.fix)}</div>'
                         f'{refs}<div class="vuln-note">Written by the model '
                         f'<code>{html.escape(finding.look.fix_model)}</code> from the facts on this card — it '
                         f'has not seen your code. Check it before you rely on it.</div>'))
        else:
            rows.append(("Suggested fix", f'<ul>{fixes}</ul>{refs}<div class="vuln-note">Rule-based suggestion '
                                          f'from what was observed — not an analysis of your code.</div>'))
    body = "".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in rows)
    return (f'<div class="vuln {finding.status}"><div class="vuln-head">'
            f'<code>{html.escape(finding.path)}</code>'
            f'{f"""<span class="vuln-scope">{scope}</span>""" if scope else ""}'
            f'{state}{buttons}</div><dl>{body}</dl></div>')


def _probes(probes: tuple[Probe, ...]) -> str:
    if not probes:
        return "No hostile request on this path is in the current window."
    items = []
    for probe in probes:
        source = f" from {html.escape(probe.source)}" if probe.source else ""
        statuses = ", ".join(str(status) for status in probe.statuses) or "—"
        samples = "".join(f"<code>{html.escape(sample)}</code>" for sample in probe.samples)
        measured = (f" — up to {_size(probe.largest)}, slowest {_took(probe.slowest_ms)}"
                    if probe.answered else "")
        signs = ""
        if probe.signs:
            badges = "".join(f'<span class="badge pending">{html.escape(sign)}</span>' for sign in probe.signs)
            signs = (f'<div class="vuln-signs" title="Names of patterns seen in the app\'s answers. '
                     f'The answers themselves are not stored.">The app\'s answers showed {badges}</div>')
        items.append(
            f"<li><b>{html.escape(probe.actor)}</b>{source} — {html.escape(probe.mode)}, "
            f"{probe.requests} request(s) {_clock(probe.first)}–{_clock(probe.last)} UTC; "
            f"the app answered {statuses}{measured}{signs}<div class=\"vuln-samples\">{samples}</div></li>")
    return f"<ul>{''.join(items)}</ul>"


def _size(count: int) -> str:
    if count < 1000:
        return f"{count} B"
    if count < 1_000_000:
        return f"{count / 1000:.1f} kB"
    return f"{count / 1_000_000:.1f} MB"


def _took(ms: float) -> str:
    return f"{ms:.0f} ms" if ms < 1000 else f"{ms / 1000:.1f} s"


_ATTACKER_REACH = (" Closing it to the attacker refuses every address MIRAGE links to him, now and while "
                   "the closure lasts; everyone else keeps using the path.")


def _close_buttons(verb: str, minutes: float, for_attacker: bool) -> str:
    """The button that closes a proposed path. One proposed for a single attacker
    can be closed to him (the gentle reach) or, the operator's call, to everyone."""
    if not for_attacker:
        return f'<button class="ok" formaction="/closures/accept">{verb} ({minutes:g} min)</button>'
    again = " again" if verb.endswith("again") else ""
    return (f'<button class="ok" formaction="/closures/accept" name="scope" value="attacker">'
            f'Close{again} for the attacker ({minutes:g} min)</button>'
            f'<button formaction="/closures/accept" name="scope" value="everyone">Close for everyone</button>')


def _second_look(review: Review | None, closed: bool = False) -> str:
    """How a finding fared when MIRAGE tried to explain it away (mirage.skeptic):
    the rule's sentence, and a model's when one reviewed it. Every word of a
    model is escaped; it is shown, never acted on from here."""
    if review is None:
        return ""
    if review.pending:
        badge = '<span class="badge pending">Second look pending</span>'
    elif review.upheld:
        badge = '<span class="badge ok">Holds</span>'
    else:
        badge = '<span class="badge neutral">Does not hold</span>'
    parts = [f"Rule: {html.escape(review.account)}."]
    if review.model:
        parts.append(f'Model <code>{html.escape(review.model)}</code> '
                     f'{"agrees" if review.model_holds else "doubts it"}: {html.escape(review.model_says)}')
    if review.pending:
        parts.append("A model's opinion is still out.")
    if review.note:
        parts.append(f"({html.escape(review.note)}.)")
    if closed and not review.pending and not review.upheld:
        # Closed before the doubt arrived, or by the operator's own button: said, not hidden.
        parts.append("The path is closed all the same — until it expires or you reopen it.")
    return f'{badge} <span class="look-txt">{" ".join(parts)}</span>'


def _proposals_panel(proposals: list, csrf_token: str = "", looks: dict | None = None) -> str:
    """What waits on the operator about a path: an agent asked to close it, or he
    reopened it and can close it again. The only way to close a path from here."""
    if not proposals:
        return ""
    rows = []
    for proposal in proposals:
        scope = " and everything beneath it" if proposal.subtree else ""
        whom = f' to one attacker ({_his(proposal.addresses)})' if proposal.addresses else ""
        if proposal.state is ProposalState.REOPENED:
            text = (f'<code>{html.escape(proposal.path)}</code>{scope} — you reopened it{whom} at '
                    f'{_clock(proposal.since)} UTC. An agent will not close it again on its own.')
            verb, badge = "Close again", '<span class="badge neutral">Reopened</span>'
        else:
            look = "" if proposal.subtree else _second_look((looks or {}).get(proposal.path))
            text = (f'<code>{html.escape(proposal.path)}</code>{scope} — <b>{html.escape(proposal.by)}</b> '
                    f'proposes closing it{whom}: {html.escape(proposal.reason or "no reason given")}. '
                    f'{f"""<span class="clos-effect">Second look — {look}</span>""" if look else ""}'
                    f'<span class="clos-effect">Nothing is closed until you press Close.'
                    f'{_ATTACKER_REACH if proposal.addresses else ""}</span>')
            verb, badge = "Close it", '<span class="badge pending">Pending</span>'
        rows.append(
            f'<form method="post" class="clos">'
            f'<input type="hidden" name="csrf" value="{html.escape(csrf_token, quote=True)}">'
            f'<input type="hidden" name="id" value="{html.escape(proposal.id, quote=True)}">'
            f'{badge}<span class="clos-txt">{text}</span>'
            f'{_close_buttons(verb, proposal.minutes, bool(proposal.addresses))}'
            f'<button formaction="/closures/dismiss">Dismiss</button></form>')
    return (f'<div class="closures proposals"><div class="clos-head">{_icon("clock")}<span>Proposed closures '
            f'({len(proposals)})</span></div>{"".join(rows)}</div>')


def _his(addresses: tuple[str, ...]) -> str:
    """One attacker's addresses, for a sentence: the first few, then a count."""
    shown = ", ".join(html.escape(address) for address in addresses[:3])
    return shown + (f" and {len(addresses) - 3} more" if len(addresses) > 3 else "")


def _reach_badge(attacker: tuple[str, ...]) -> str:
    if attacker:
        return (f'<span class="badge neutral" title="Every address MIRAGE links to this attacker; '
                f'everyone else is unaffected">Attacker only · {len(attacker)} '
                f'address{"es" if len(attacker) != 1 else ""}</span>')
    return '<span class="badge neutral" title="Nobody reaches this path">Everyone</span>'


def _reach_field(attacker: tuple[str, ...], group: str) -> str:
    """Which closure a Reopen button means: the one for everyone, or one attacker's."""
    scope = (group or attacker[0]) if attacker else "everyone"
    return f'<input type="hidden" name="scope" value="{html.escape(scope, quote=True)}">'


def _closures_panel(closed: list[ClosedPath], csrf_token: str = "") -> str:
    """Every path MIRAGE is keeping closed: what, why, until when, whether an
    edge is really doing it, what it has turned away — and the way back."""
    if not closed:
        return ""
    rows = "".join(_closure_row(entry, csrf_token) for entry in closed)
    everything = ""
    if len(closed) > 1:
        everything = (f'<form method="post" action="/reopen-all" class="clos-all">'
                      f'<input type="hidden" name="csrf" value="{html.escape(csrf_token, quote=True)}">'
                      f'<button>{_icon("rotate-ccw")}Reopen all</button></form>')
    return (f'<div class="closures"><div class="clos-head">{_icon("lock")}<span>Closed paths '
            f'({len(closed)})</span>{everything}</div>'
            f'{rows}</div>')


def _closure_row(entry: ClosedPath, csrf_token: str) -> str:
    scope = " and everything beneath it" if entry.subtree else ""
    if entry.enforced:
        state = '<span class="clos-state on">Enforced by the edge</span>'
        effect = (f'turned away {entry.turned_away} request(s) from {entry.addresses} address(es) '
                  f'since {_clock(entry.since)}' if entry.turned_away else
                  f'nothing has asked for it since {_clock(entry.since)}')
    elif entry.attacker:
        state = '<span class="clos-state off">Not enforced</span>'
        effect = ("no MIRAGE edge is acting on client addresses (MIRAGE_TRUSTED_PROXIES), so this path "
                  "is still open to him")
    else:
        state = '<span class="clos-state off">Not enforced</span>'
        effect = "no MIRAGE edge is reading directives, so this path is still open"
    reason = f' · {html.escape(entry.reason)}' if entry.reason else ""
    whom = (f'only for one attacker ({_his(entry.attacker)}) — everyone else keeps using it —'
            if entry.attacker else 'for everyone')
    return (
        f'<form method="post" action="/reopen" class="clos">'
        f'<input type="hidden" name="csrf" value="{html.escape(csrf_token, quote=True)}">'
        f'<input type="hidden" name="path" value="{html.escape(entry.path, quote=True)}">'
        f'{_reach_field(entry.attacker, entry.group)}'
        f'<span class="clos-txt"><code>{html.escape(entry.path)}</code>{scope} — answered 503 {whom} '
        f'until {_clock(entry.until)} UTC{reason}'
        f'<span class="clos-effect">{effect}</span></span>'
        f'{_reach_badge(entry.attacker)}{state}<button>{_icon("rotate-ccw")}Reopen now</button></form>')


_MODE_ICONS = {"deterministic": "list-checks", "advisor": "user-check", "autonomous": "zap"}


def _mode_switch(posture: Posture, csrf_token: str) -> str:
    """Three modes, one of them active — each says what MIRAGE does in it, and
    the other two carry the button that turns them on."""
    cards = []
    for choice in posture.choices:
        value = choice.mode.value
        active = value == posture.mode
        if active:
            control = '<span class="badge ok">Active</span>'
        else:
            locked = "" if choice.available else " disabled"
            control = f'<button name="mode" value="{value}"{locked}>Turn on</button>'
        note = (f'<span class="mode-off">{html.escape(choice.why_not)}</span>'
                if not choice.available and not active else "")
        cards.append(
            f'<div class="mode-card{" current" if active else ""}" data-mode="{value}">'
            f'<div class="mode-top"><span class="mode-name">{_icon(_MODE_ICONS.get(value, "settings-2"))}'
            f'{html.escape(choice.label)}</span>{control}</div>'
            f'<p>{html.escape(choice.summary)}</p>{note}</div>')
    return (f'<form method="post" action="/mode" class="modes">'
            f'<input type="hidden" name="csrf" value="{html.escape(csrf_token, quote=True)}">'
            f'{"".join(cards)}</form>')


def _mode_line(posture: Posture) -> str:
    """On a page that is not the switch: which mode is on, and where to change it."""
    for choice in posture.choices:
        if choice.mode.value == posture.mode:
            return (f'<div class="posture-item is"><span class="posture-key">Operating mode</span>'
                    f'<b>{html.escape(choice.label)}</b>'
                    f'<span class="posture-what">{html.escape(choice.summary)}</span>'
                    f'<a class="posture-link" href="/">Change</a></div>')
    return ""


def _posture_bar(posture: Posture | None, csrf_token: str = "", switchable: bool = True) -> str:
    """The standing answer to "what will MIRAGE do, and will it ask me first?"."""
    if posture is None:
        return ""
    if posture.choices:
        if switchable:
            return _mode_switch(posture, csrf_token) + _edge_bar(posture)
        return _edge_bar(posture, [_mode_line(posture)])
    if posture.supervised:
        mode = ("ask", "Asks you first",
                "slowing or decoying an attacker waits for your Approve; until then he sees no change",
                "MIRAGE_APPROVAL=supervised")
    else:
        mode = ("auto", "Acts on its own",
                "a confirmed attacker is slowed and decoyed without asking you",
                "MIRAGE_APPROVAL=auto")
    items = [_posture_item("Response mode", *mode)]
    return _edge_bar(posture, items)


def _edge_bar(posture: Posture, items: list[str] | None = None) -> str:
    """Whether an edge is really carrying decisions out — said per kind of decision."""
    items = list(items or [])
    if posture.edge_enforcing is True:
        items.append(_posture_item("Slowing attackers", "on", "Connected",
                                   "a decided slow-down is carried out on the attacker's requests"))
    elif posture.edge_enforcing is False:
        items.append(_posture_item("Slowing attackers", "off", "Not enforcing",
                                   "decisions are shown here, but nothing is slowed",
                                   "MIRAGE_TRUSTED_PROXIES"))
    if posture.edge_closing is True:
        items.append(_posture_item("Closing paths", "on", "Connected",
                                   "a path you close is answered 503 by the edge — for everyone, or only "
                                   "for one attacker — until it expires or you reopen it",
                                   "python -m mirage close <path>"))
    elif posture.edge_closing is False:
        items.append(_posture_item("Closing paths", "off", "Not enforcing",
                                   "no MIRAGE edge is reading directives, so closing a path changes nothing",
                                   "python -m mirage edge"))
    if posture.models_limited == "all":
        items.append(_posture_item("Asking a model", "off", "Limit reached",
                                   "this hour's allowance of questions to a model is used; until it starts "
                                   "again MIRAGE decides by its rules alone", "MIRAGE_MODEL_CALLS_PER_HOUR"))
    elif posture.models_limited == "others":
        items.append(_posture_item("Asking a model", "off", "Second look only",
                                   "most of this hour's questions to a model are used; the rest are kept "
                                   "for the second look at a hole", "MIRAGE_MODEL_CALLS_PER_HOUR"))
    return f'<div class="posture">{"".join(items)}</div>' if items else ""


def _posture_item(key: str, kind: str, state: str, meaning: str, setting: str = "") -> str:
    setting = f' <code>{html.escape(setting)}</code>' if setting else ""
    return (f'<div class="posture-item {kind}"><span class="posture-key">{html.escape(key)}</span>'
            f'<b>{html.escape(state)}</b><span class="posture-what">{html.escape(meaning)}{setting}</span></div>')


def _approvals_banner(pending: list, csrf_token: str = "") -> str:
    """In supervised mode, the operator's go/no-go on each held consequential
    action. Posts to the localhost console only — there is no network approval —
    and carries this console's own token, so another page cannot post it for him."""
    if not pending:
        return ""
    cards = "".join(
        f'<form method="post" class="appr">'
        f'<input type="hidden" name="csrf" value="{html.escape(csrf_token, quote=True)}">'
        f'<span class="badge pending">Pending</span>'
        f'<span class="appr-txt"><b>{html.escape(request.actor)}</b> — proposes '
        f'<b>{request.proposed.name}</b>: {html.escape(request.rationale)}</span>'
        f'<button class="ok" formaction="/approve/{quote(request.actor)}">Approve</button>'
        f'<button class="no" formaction="/decline/{quote(request.actor)}">Decline</button>'
        f'</form>'
        for request in pending
    )
    return (f'<div class="approvals"><div class="appr-head">{_icon("clock")}<span>Awaiting your approval '
            f'({len(pending)})</span></div>{cards}</div>')


def _campaign_pill(campaigns: list) -> str:
    if not campaigns:
        return ""
    linked = sum(campaign.size for campaign in campaigns)
    return f'<span class="count"><b>{len(campaigns)}</b> campaign{"s" if len(campaigns) != 1 else ""} · {linked} linked</span>'


def _nav(current: str = "Detections", linked: bool = False, badges: dict[str, int] | None = None) -> str:
    """The sidebar. `linked`: this is the live console, so its other pages exist
    (a static report is one file — its other entries are shown, not linked)."""
    badges = badges or {}
    groups = []
    for label, items in _NAV:
        links = []
        for title, icon, href in items:
            inner = f'{_icon(icon)}<span>{html.escape(title)}</span>'
            if badges.get(title):
                inner += f'<span class="badge">{badges[title]}</span>'
            if title == current:
                links.append(f'<a class="active">{inner}</a>')
            elif href is None:
                links.append(f'<a class="disabled">{inner}<span class=soon>soon</span></a>')
            elif linked:
                links.append(f'<a class="link" href="{href}">{inner}</a>')
            else:
                links.append(f'<a class="disabled">{inner}</a>')
        groups.append(f'<div class="group-label">{html.escape(label)}</div>{"".join(links)}')
    return "".join(groups)


def _icon(name: str) -> str:
    return (f'<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{_ICONS[name]}</svg>')


def _incident(incident: Incident, index: int, assessment: Assessment | None,
              campaign: str | None, package: EvidencePackage | None = None,
              decoy_preview: tuple[str, str] | None = None,
              verification: Verification | None = None, live: bool = False,
              enforcement: Outcome | None = None) -> str:
    detection = incident.detection
    verdict = detection.verdict
    stats = _session_stats(detection.requests)
    state = "attacker" if verdict.is_attacker else "clean"
    mode = verdict.mode if verdict.is_attacker else "—"
    expandable = verdict.is_attacker
    head = f"""
      <tr class="head"{f' onclick="toggle({index})"' if expandable else ''}>
        <td class="caret">{_icon('chevron') if expandable else ''}</td>
        <td class="actor">{_actor_cell(detection, campaign)}</td>
        <td><span class="badge {state}">{'Attacker' if verdict.is_attacker else 'Clean'}</span></td>
        <td>
          <div class="conf">
            <span class="bar"><span class="fill" style="width:{min(verdict.score, 1) * 100:.0f}%"></span></span>
            <span class="num">{verdict.score:.2f}</span>
          </div>
        </td>
        <td class="mode">{html.escape(mode)}</td>
        <td>{_response_badge(incident)}</td>
        <td class="n">{stats['requests']:.0f}</td>
        <td class="n">{stats['not_found_pct']:.0f}%</td>
        <td class="n">{stats['median_gap_ms']:.0f} ms</td>
      </tr>"""
    if not expandable:
        return f'<tbody class="incident">{head}</tbody>'
    detail = f"""
      <tr class="detail" id="detail-{index}"><td colspan="{_COLUMNS}">
        {_analyst(assessment, incident.response.label if incident.response else None, verification)}
        {_section("search", "How MIRAGE reached this",
                  f'<ol class="reasoning">{_reasoning(incident, campaign, verification, enforcement)}</ol>')}
        {_section("shield-alert", "Response taken", f'<div class="story">{_story(incident, enforcement)}</div>')}
        {_decoy_preview_section(decoy_preview)}
        {_section("eye", "What the decoy revealed", _intel(incident))}
        {_evidence_section(package, live)}
      </td></tr>"""
    return f'<tbody class="incident">{head}{detail}</tbody>'


def _decoy_preview_section(preview: tuple[str, str] | None) -> str:
    if preview is None:
        return ""
    path, body = preview
    snippet = body if len(body) <= 900 else body[:900] + "\n…"
    inner = (f'<p class="muted">The app-native fake planted at <span class="mono">{html.escape(path)}</span>'
             f' — a representative deterministic render; a live decoy is LLM-written when a model is configured.</p>'
             f'<pre class="decoy-body">{html.escape(snippet)}</pre>')
    return _section("crosshair", "Decoy served (preview)", inner)


def _evidence_section(package: EvidencePackage | None, live: bool = False) -> str:
    if package is None:
        return ""
    return _section("file-text", "Evidence (for a report)", _evidence_package(package, live))


def _evidence_package(package: EvidencePackage, live: bool = False) -> str:
    origin = next((fact.detail for fact in package.facts
                   if fact.kind == "decoy_touch" and fact.detail.get("real_origin")), None)
    origin_line = (
        f'<li><strong>real origin (credential reuse):</strong> '
        f'<span class="mono">{html.escape(origin.get("source_ip") or "—")}</span></li>'
        if origin else
        '<li class="muted">real origin not yet revealed — appears here on a credential reuse</li>')
    return f"""
      <div class="evidence-pkg">
        <ul class="evidence">
          <li><b>{len(package.facts)}</b> observed facts — hash-chained, each entry sealing the one before</li>
          {origin_line}
          <li>integrity: chain head <span class="mono">{html.escape(package.chain_head[:12] or "—")}…</span>, HMAC-SHA256 signed</li>
        </ul>
        <p class="muted">Facts are only what the actor did on our own surface; the analyst note above is
        MIRAGE's interpretation, kept in a separate layer. {html.escape(package.inference.disclaimer)}</p>
        {_evidence_export(package, live)}
      </div>"""


def _evidence_export(package: EvidencePackage, live: bool) -> str:
    if live:
        href = f"/evidence/{html.escape(quote(package.inference.actor, safe=''))}.json"
        return f'<a class="dl" href="{href}" download>Download signed package (.json)</a>'
    return '<p class="muted">Export the full signed package: <code>python -m mirage evidence &lt;log&gt;</code></p>'


def _analyst(assessment: Assessment | None, taken: str | None,
             verification: Verification | None = None) -> str:
    if assessment is None:
        return ('<div class="analyst pending"><div class="section-title">'
                f'{_icon("brain")}<span>Analyst</span></div>'
                '<p class="muted">Assessing…</p></div>')
    source = "Claude" if "claude" in assessment.source.lower() else html.escape(assessment.source)
    return f"""
      <div class="analyst">
        <div class="analyst-head"><span class="section-title">{_icon("brain")}<span>Analyst</span></span>
          {_stance_suggestion(assessment.stance, taken)}
          {_verify_chip(verification)}
          <span class="conf-chip {html.escape(assessment.confidence)}">{html.escape(assessment.confidence)} confidence</span>
          <span class="by">{source}</span></div>
        <p class="assess">{html.escape(assessment.summary)}</p>
        <p class="assess"><span class="k">Intent</span> {html.escape(assessment.intent)}</p>
        <p class="assess rec"><span class="k">Recommends</span> {html.escape(assessment.recommendation)}</p>
      </div>"""


def _verify_chip(verification: Verification | None) -> str:
    """A second, skeptical model's call on the flag — the false-positive gate,
    surfaced so the operator never acts on an unverified flag."""
    if verification is None:
        return ""
    if verification.upheld:
        return ('<span class="verify ok" title="a second, skeptical pass could not explain it away">'
                'flag verified</span>')
    return (f'<span class="verify fp" title="{html.escape(verification.benign_explanation)}">'
            'possible false positive</span>')


def _stance_suggestion(suggested: str, taken: str | None) -> str:
    if not suggested:
        return ""
    if taken and suggested != taken:
        return (f'<span class="suggests diverge" title="the analyst would act differently from the rule">'
                f'rule {html.escape(taken)} → suggests {html.escape(suggested)}</span>')
    return f'<span class="suggests">suggests {html.escape(suggested)}</span>'


def _response_badge(incident: Incident) -> str:
    response = incident.response
    if response is None or response.stance is Stance.OBSERVE:
        return '<span class="resp none">—</span>'
    return f'<span class="resp {_STANCE_CLASS[response.stance]}">{response.label.capitalize()}</span>'


def _story(incident: Incident, enforcement: Outcome | None = None) -> str:
    response = incident.response
    if response is None:
        return ""
    steps = [_step("warn", "Operator warned",
                   f"flagged as {incident.detection.verdict.mode} attacker — the attacker sees no change")]
    if response.stance >= Stance.SLOW:
        steps.append(_slow_step(response.delay_seconds, enforcement))
    if response.stance is Stance.DECOY and response.decoy is not None:
        steps.append(_step("decoy", "Decoy planted",
                           f"routed to <code>{html.escape(response.decoy.path)}</code>, "
                           f"tagged <code>{html.escape(response.decoy.token)}</code>"))
    return "".join(steps)


def _slow_step(delay_seconds: float, enforcement: Outcome | None) -> str:
    """Deciding to slow someone is not slowing him. With a live actuator the
    console says which of the two happened, and why."""
    if enforcement is None:
        return _step("slow", "Slowed down",
                     f"our responses delayed to {delay_seconds:.0f}s, burning his time")
    where = ", ".join(f"<code>{html.escape(address)}</code>" for address in enforcement.addresses)
    if enforcement.state is Enforcement.ENFORCED:
        return _step("slow", "Slowed down",
                     f"the edge holds each request from {where} for {enforcement.delay_seconds:.0f}s "
                     f"before it reaches the app — until {_clock(enforcement.until)} UTC, renewed while "
                     f"the attack lasts")
    if enforcement.state is Enforcement.PENDING:
        return _step("slow", "Slow decided", "being handed to the edge")
    if enforcement.state is Enforcement.LAPSED:
        return _step("slow", "Slow decided — no longer in force",
                     f"{where} has sent nothing hostile for longer than a hold lasts, so nothing "
                     f"is being held now")
    return _step("warn", "Slow decided — not enforced", {
        Enforcement.NO_ENFORCER: f"the hold on {where} is issued, but no MIRAGE edge is enforcing "
                                 f"directives, so his responses are not delayed. The edge acts on a "
                                 f"client address only once it is told who may set CF-Connecting-IP "
                                 f"(<code>MIRAGE_TRUSTED_PROXIES</code>)",
        Enforcement.NO_ADDRESS: "this log carries no client address to hold",
        Enforcement.MIXED_SOURCES: f"this session blends several addresses ({where}), so no single "
                                   f"one is proven hostile — run <code>watch --group-by ip</code> to "
                                   f"judge each address on its own",
        Enforcement.SHARED_ADDRESS: f"{where} also shows normal traffic that is not just the lead-in "
                                    f"to this attack — holding the address would slow that too",
        Enforcement.AT_CAPACITY: "the directive store is full, so no new hold could be issued",
        Enforcement.UNAVAILABLE: "the directive store could not be written",
    }[enforcement.state])


def _step(kind: str, title: str, detail: str) -> str:
    return (f'<div class="step {kind}"><span class="dot"></span>'
            f'<span class="step-title">{html.escape(title)}</span>'
            f'<span class="step-detail">{detail}</span></div>')


def _reasoning(incident: Incident, campaign: str | None,
               verification: Verification | None = None,
               enforcement: Outcome | None = None) -> str:
    """A plain-language, step-by-step trail of how MIRAGE reached its call — built
    from the real signals the verdict and the analyst reasoned over, never invented."""
    detection = incident.detection
    verdict = detection.verdict
    response = incident.response
    steps = [f"Watched {len(detection.requests)} request(s) from this session and measured how it "
             "behaves — not who it is."]
    steps += [f"Noticed: {signal.evidence}." for signal in verdict.signals
              if signal.strength > 0.0 and signal.evidence]
    if verdict.is_attacker:
        steps.append(f'That is the "{verdict.mode}" pattern of an automated tool, not a person clicking around.')
    if detection.identity is not None and detection.identity.is_returning:
        steps.append(f"Recognised it — the same behavioural signature has appeared "
                     f"{detection.identity.sightings} time(s) before.")
    if campaign:
        steps.append(f"Linked it to other sessions acting the same way (campaign {campaign}) — "
                     "likely one operation, not a lone actor.")
    line = "past the 0.50 line, so flagged as an attacker" if verdict.is_attacker else "below the 0.50 line, so left alone"
    steps.append(f"Added the signals up to {verdict.score:.2f} of 1.00 — {line}.")
    if verification is not None:
        if verification.upheld:
            steps.append("A second, skeptical pass tried to explain it away as benign and could not — flag upheld.")
        else:
            steps.append("A second, skeptical pass found a plausible benign explanation "
                         f"({verification.benign_explanation}) — holding, not escalating, until it does "
                         "something a benign client would not.")
    if response is not None and response.stance is not Stance.OBSERVE:
        actions = ["warned you"]
        if response.stance >= Stance.SLOW:
            held = enforcement is None or enforcement.state is Enforcement.ENFORCED
            actions.append(f"slowed its requests to {response.delay_seconds:.0f}s" if held
                           else "decided to slow it, which is not being enforced")
        if response.stance is Stance.DECOY and response.decoy is not None:
            actions.append("planted a decoy made just for it")
        steps.append("Acted one rung at a time: " + ", then ".join(actions) + " (shown below).")
    for touch in incident.touches:
        if touch.is_real_origin:
            steps.append(f"It reused the decoy's credentials from {touch.source_ip or 'an unknown address'} — "
                         "a real origin an IP block would never surface.")
        else:
            steps.append("It fetched the decoy — a touch only a hostile actor makes.")
    return "".join(f"<li>{html.escape(step)}</li>" for step in steps)


def _intel(incident: Incident) -> str:
    if not incident.touches:
        return ("<p class='muted'>Bait is planted. His real origin appears here the moment "
                "he uses the decoy's credentials or opens its link.</p>")
    lead = "He bit — the decoy handed us this:"
    rows = "".join(_touch_row(touch) for touch in incident.touches)
    return (f"<p class='bit'>{lead}</p>"
            f"<table class='intel'><thead><tr>"
            f"<th>Signal</th><th>Source IP</th><th>User-Agent</th><th>When (UTC)</th>"
            f"</tr></thead><tbody>{rows}</tbody></table>")


def _touch_row(touch: Touch) -> str:
    gold = " gold" if touch.is_real_origin else ""
    label = "Credential reuse — real origin" if touch.is_real_origin else "Decoy fetched — session IP"
    return (f"<tr class='t{gold}'><td>{html.escape(label)}</td>"
            f"<td class='mono'>{html.escape(touch.source_ip or '—')}</td>"
            f"<td class='mono ua'>{html.escape(touch.user_agent or '—')}</td>"
            f"<td class='mono'>{_clock(touch.ts)}</td></tr>")


def _clock(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(ts)) if ts else "—"


def _actor_cell(detection, campaign: str | None) -> str:
    identity = detection.identity
    name = html.escape(identity.actor_id) if identity is not None else html.escape(detection.actor)
    tag = f'<span class="campaign">campaign {html.escape(campaign)}</span>' if campaign else ""
    origin = f'<div class="origin">{html.escape(detection.source)}</div>' if detection.source else ""
    seen = f'<div class="seen">seen {identity.sightings}×</div>' if identity is not None else ""
    return f"{name}{tag}{_held_tag(detection.requests)}{origin}{seen}"


def _held_tag(requests: list[Request]) -> str:
    """Mark a session whose requests the edge itself held or refused. Its pace
    and status codes are partly our doing, so it can read as slow, quiet — even
    CLEAN — while being the attacker we are holding."""
    held = sum(request.enforced in HOLD_MARKS for request in requests)
    if not held:
        return ""
    return (f'<span class="held" title="The edge held or refused {held} of this session\'s '
            f'{len(requests)} requests on a slow directive, so its timing and status codes '
            f'reflect our hold, not only the client.">held by MIRAGE</span>')


def _session_stats(requests: list[Request]) -> dict[str, float]:
    paths = [request.path.split("?", 1)[0] for request in requests]
    moments = sorted(request.timestamp for request in requests)
    gaps = [later - earlier for earlier, later in zip(moments, moments[1:])]
    return {
        "requests": len(requests),
        "not_found_pct": 100 * sum(request.status == 404 for request in requests) / len(requests),
        "median_gap_ms": (statistics.median(gaps) * 1000) if gaps else 0.0,
    }


def _empty() -> str:
    return f'<tr><td colspan="{_COLUMNS}" class="empty">No traffic yet. Waiting for the stream…</td></tr>'


_DETECTIONS = """<div class="wrap">
      {posture}
      {approvals}
      {proposals}
      {closures}
      <div class="panel">
        <table>
          <thead><tr>
            <th></th><th>Actor</th><th>Verdict</th><th>Confidence</th><th>Mode</th><th>Response</th>
            <th class="r">Req</th><th class="r">404%</th><th class="r">Gap</th>
          </tr></thead>
          {rows}
        </table>
      </div>
    </div>"""

_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">{refresh}
<title>MIRAGE — detections</title>
<style>
  :root {{
    --background: oklch(1 0 0); --foreground: oklch(0.145 0 0); --card: oklch(1 0 0);
    --muted: oklch(0.97 0 0); --muted-foreground: oklch(0.556 0 0);
    --border: oklch(0.922 0 0); --primary: oklch(0.205 0 0);
    --primary-foreground: oklch(0.985 0 0); --destructive: oklch(0.577 0.245 27.325);
    --warn: oklch(0.72 0.17 65); --ok: oklch(0.62 0.15 155);
    --slow: oklch(0.6 0.13 240); --decoy: oklch(0.55 0.22 300);
    --accent: oklch(0.97 0 0); --sidebar: oklch(0.985 0 0);
    --radius: 0.625rem; --radius-xl: calc(var(--radius) + 4px);
    --shadow-xs: 0 1px 2px 0 rgb(0 0 0 / 0.05);
    --font-sans: "Geist", "Inter", ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    --font-mono: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; display:flex; min-height:100vh; background:var(--background); color:var(--foreground);
         font-family:var(--font-sans); font-size:14px; line-height:1.5; -webkit-font-smoothing:antialiased; }}
  code {{ font-family:var(--font-mono); font-size:12.5px; background:var(--muted); border:1px solid var(--border);
         border-radius:6px; padding:1px 6px; }}
  .ico {{ width:16px; height:16px; flex:none; }}

  /* sidebar — the inset, floating card */
  aside {{ width:248px; flex:none; margin:8px; padding:8px; background:var(--sidebar);
          border:1px solid var(--border); border-radius:var(--radius-xl); box-shadow:var(--shadow-xs);
          display:flex; flex-direction:column; gap:2px; position:sticky; top:8px;
          height:calc(100vh - 16px); overflow:auto; }}
  aside .brand {{ display:flex; align-items:center; gap:10px; font-weight:600; font-size:15px;
                 letter-spacing:-0.01em; padding:8px 8px 10px; }}
  aside .brand .mark {{ width:28px; height:28px; border-radius:8px; background:var(--primary);
                       color:var(--primary-foreground); display:grid; place-items:center; }}
  aside .group-label {{ font-size:12px; color:var(--muted-foreground); font-weight:500; padding:14px 8px 6px; }}
  aside a {{ display:flex; align-items:center; gap:10px; height:34px; padding:0 8px; border-radius:8px;
            font-size:14px; cursor:default; color:var(--foreground); text-decoration:none; }}
  aside a.active {{ background:var(--accent); font-weight:500; }}
  aside a.disabled {{ color:var(--muted-foreground); }}
  aside a.link {{ cursor:pointer; }}
  aside a.link:hover {{ background:var(--accent); }}
  aside a .badge {{ margin-left:auto; min-width:20px; height:20px; padding:0 6px; border-radius:999px;
                   border:0; background:var(--warn); color:#fff; font-size:11px; font-weight:600;
                   display:grid; place-items:center; }}
  aside a .badge::before {{ display:none; }}
  aside a .soon {{ margin-left:auto; font-size:11px; color:var(--muted-foreground);
                  border:1px solid var(--border); border-radius:999px; padding:0 7px; }}
  aside .foot {{ margin-top:auto; color:var(--muted-foreground); font-size:12px; padding:10px 8px 6px;
                border-top:1px solid var(--border); }}

  /* page */
  main {{ flex:1; display:flex; flex-direction:column; min-width:0; }}
  .toolbar {{ padding:24px 24px 4px; display:flex; align-items:flex-start; gap:8px; }}
  .toolbar .titles {{ display:flex; flex-direction:column; gap:2px; margin-right:auto; }}
  .toolbar h1 {{ margin:0; font-size:20px; font-weight:600; letter-spacing:-0.015em; line-height:1.3; }}
  .toolbar .tag {{ color:var(--muted-foreground); font-size:14px; }}
  .count {{ display:inline-flex; align-items:center; gap:4px; height:32px; padding:0 12px; font-size:13px;
           color:var(--muted-foreground); background:var(--card); border:1px solid var(--border);
           border-radius:8px; box-shadow:var(--shadow-xs); white-space:nowrap; }}
  .count b {{ color:var(--foreground); font-weight:600; }}
  .wrap {{ padding:16px 24px 32px; display:flex; flex-direction:column; gap:16px; }}
  .panel, .mode-card, .posture, .approvals, .closures, .vuln, .stat {{
    background:var(--card); border:1px solid var(--border); border-radius:var(--radius-xl);
    box-shadow:var(--shadow-xs); }}
  .panel {{ overflow:hidden; }}

  /* badges — a small tinted chip with a dot; the only place colour lives */
  .badge, .resp, .clos-state, .posture-item b {{
    display:inline-flex; align-items:center; gap:6px; height:22px; padding:0 8px; border-radius:6px;
    font-size:12px; font-weight:500; line-height:1; white-space:nowrap; border:1px solid transparent; }}
  .badge::before, .resp::before, .clos-state::before, .posture-item b::before {{
    content:""; width:6px; height:6px; border-radius:999px; background:currentColor; flex:none; }}
  .badge.ok, .badge.pending, .clos-state, .resp.warn, .resp.slow, .resp.decoy, .posture-item b {{
    background:color-mix(in oklab, var(--c) 10%, var(--background));
    color:color-mix(in oklab, var(--c) 70%, var(--foreground));
    border-color:color-mix(in oklab, var(--c) 30%, var(--background)); }}
  .badge.ok, .clos-state.on, .posture-item.on b, .posture-item.auto b {{ --c:var(--ok); }}
  .badge.pending, .clos-state.off, .resp.warn, .posture-item.off b, .posture-item.ask b {{ --c:var(--warn); }}
  .resp.slow {{ --c:var(--slow); }}
  .resp.decoy {{ --c:var(--decoy); }}
  .badge.attacker {{ background:var(--destructive); color:#fff; }}
  .badge.closed {{ background:var(--primary); color:var(--primary-foreground); }}
  .badge.clean, .badge.neutral, .posture-item.is b {{
    background:var(--background); color:var(--muted-foreground); border-color:var(--border); }}
  .posture-item.is b {{ color:var(--foreground); }}
  .resp.none {{ height:auto; padding:0; border:0; color:var(--muted-foreground); font-weight:400; }}
  .resp.none::before {{ display:none; }}

  /* the detections table */
  table {{ width:100%; border-collapse:collapse; }}
  thead th {{ height:44px; padding:0 16px; text-align:left; font-weight:500; font-size:13px;
             color:var(--foreground); white-space:nowrap; border-bottom:1px solid var(--border); }}
  thead th.r {{ text-align:right; }}
  tbody.incident {{ border-bottom:1px solid var(--border); }}
  tbody.incident:last-child {{ border-bottom:0; }}
  tr.head td {{ padding:14px 16px; vertical-align:middle; white-space:nowrap; }}
  tr.head[onclick] {{ cursor:pointer; }}
  tr.head[onclick]:hover {{ background:var(--muted); }}
  td.caret {{ width:28px; color:var(--muted-foreground); }}
  td.caret .ico {{ width:15px; height:15px; transition:transform .12s ease; }}
  tbody.incident.open td.caret .ico {{ transform:rotate(90deg); }}
  .actor {{ font-family:var(--font-mono); font-size:13px; font-weight:500; }}
  .actor .seen, .actor .origin {{ font-size:12px; font-weight:400; color:var(--muted-foreground); margin-top:2px; }}
  .actor .seen {{ font-family:var(--font-sans); }}
  .actor .held, .actor .campaign {{ font-family:var(--font-sans); font-size:11px; font-weight:500;
                  margin-left:8px; padding:1px 8px; border-radius:999px; vertical-align:middle;
                  color:var(--foreground); border:1px solid var(--border); }}
  .conf {{ display:flex; align-items:center; gap:8px; min-width:150px; }}
  .conf .bar {{ flex:1; height:6px; background:var(--muted); border-radius:999px; overflow:hidden; }}
  .conf .fill {{ display:block; height:100%; background:var(--primary); }}
  .conf .num {{ font-variant-numeric:tabular-nums; font-size:12px; color:var(--muted-foreground); }}
  .mode {{ color:var(--muted-foreground); font-size:13px; }}
  td.n {{ text-align:right; font-variant-numeric:tabular-nums; font-size:13px; }}

  tr.detail {{ display:none; }}
  tbody.incident.open tr.detail {{ display:table-row; }}
  tr.detail > td {{ padding:4px 24px 20px 42px; background:var(--muted); }}
  .story {{ display:flex; flex-direction:column; gap:0; margin:2px 0 0; }}
  .step {{ display:flex; align-items:baseline; gap:10px; padding:7px 0 7px 16px; position:relative;
           border-left:2px solid var(--border); }}
  .step .dot {{ position:absolute; left:-5px; top:11px; width:8px; height:8px; border-radius:999px; }}
  .step.warn .dot {{ background:var(--warn); }}
  .step.slow .dot {{ background:var(--slow); }}
  .step.decoy .dot {{ background:var(--decoy); }}
  .step-title {{ font-weight:600; font-size:13px; white-space:nowrap; }}
  .step-detail {{ color:var(--muted-foreground); font-size:13px; }}
  .step code {{ font-family:ui-monospace,Menlo,monospace; font-size:12px; background:var(--muted);
                border:1px solid var(--border); border-radius:5px; padding:1px 5px; color:var(--foreground); }}
  .section {{ background:var(--background); border-radius:12px; padding:16px; margin-top:12px;
              box-shadow:inset 0 0 0 1px color-mix(in oklab, var(--foreground) 10%, transparent); }}
  .section-title {{ display:flex; align-items:center; gap:8px; font-size:15px; font-weight:500;
                    color:var(--foreground); margin-bottom:10px; }}
  .section-title .ico {{ width:15px; height:15px; flex:none; color:var(--muted-foreground); }}
  ul.evidence {{ margin:0; padding-left:18px; color:var(--foreground); font-size:13px; }}
  ul.evidence li {{ margin:3px 0; }}
  ol.reasoning {{ margin:4px 0 2px; padding-left:22px; color:var(--foreground); font-size:13px; }}
  ol.reasoning li {{ margin:5px 0; line-height:1.5; padding-left:3px; }}
  ol.reasoning li::marker {{ color:var(--muted-foreground); font-weight:600; }}
  .muted {{ color:var(--muted-foreground); font-size:13px; margin:0; }}
  .bit {{ font-weight:600; font-size:13px; margin:0 0 10px; }}
  table.intel {{ width:auto; min-width:min(640px,100%); border:1px solid var(--border);
                 border-radius:8px; overflow:hidden; }}
  table.intel th {{ height:34px; padding:0 12px; background:var(--background); }}
  table.intel td {{ padding:8px 12px; border-top:1px solid var(--border); font-size:12px; white-space:nowrap; }}
  table.intel tr.gold td {{ background:color-mix(in oklab, var(--decoy) 12%, var(--background)); }}
  table.intel tr.gold td:first-child {{ font-weight:600; color:var(--decoy); }}
  .mono {{ font-family:ui-monospace,Menlo,monospace; }}
  pre.decoy-body {{ margin:6px 0 0; padding:10px 12px; border-radius:var(--radius);
    background:var(--muted); border:1px solid var(--border); border-left:3px solid var(--decoy);
    font-family:ui-monospace,Menlo,monospace; font-size:12px; line-height:1.5; color:var(--foreground);
    max-height:260px; overflow:auto; white-space:pre-wrap; word-break:break-word; }}
  a.dl {{ display:inline-block; margin-top:8px; padding:5px 12px; border-radius:var(--radius);
    border:1px solid var(--border); background:var(--background); color:var(--foreground);
    font-size:12px; font-weight:600; text-decoration:none; }}
  a.dl:hover {{ background:var(--accent); }}
  .ua {{ max-width:260px; overflow:hidden; text-overflow:ellipsis; }}

  .analyst {{ background:var(--background); border-radius:12px; padding:16px; margin:12px 0 0;
              box-shadow:inset 0 0 0 1px color-mix(in oklab, var(--foreground) 10%, transparent); }}
  .analyst-head {{ display:flex; align-items:center; gap:10px; margin-bottom:10px; }}
  .analyst-head .section-title {{ margin:0; }}
  .conf-chip {{ font-size:10px; font-weight:600; text-transform:uppercase; letter-spacing:0.03em;
                padding:1px 8px; border-radius:999px; border:1px solid var(--border);
                color:var(--muted-foreground); }}
  .conf-chip.high {{ border-color:var(--destructive); color:var(--destructive); }}
  .conf-chip.medium {{ border-color:var(--warn); color:var(--warn); }}
  .suggests {{ font-size:10px; font-weight:600; text-transform:uppercase; letter-spacing:0.03em;
               padding:1px 8px; border-radius:999px; border:1px solid var(--border);
               color:var(--muted-foreground); }}
  .suggests.diverge {{ color:var(--decoy); border-color:color-mix(in oklab, var(--decoy) 45%, var(--border)); }}
  .verify {{ font-size:10px; font-weight:600; text-transform:uppercase; letter-spacing:0.03em;
             padding:1px 8px; border-radius:999px; border:1px solid var(--border); cursor:help; }}
  .verify.ok {{ color:var(--primary); border-color:color-mix(in oklab, var(--primary) 45%, var(--border)); }}
  .verify.fp {{ color:var(--warn); border-color:color-mix(in oklab, var(--warn) 55%, var(--border));
                background:color-mix(in oklab, var(--warn) 12%, transparent); }}
  .analyst-head .by {{ margin-left:auto; font-size:11px; color:var(--muted-foreground); }}
  p.assess {{ margin:5px 0; font-size:13px; }}
  p.assess .k {{ font-weight:600; margin-right:4px; }}
  p.assess.rec {{ color:var(--foreground); }}
  .analyst.pending p {{ margin:0; }}
  td.empty {{ padding:24px 14px; color:var(--muted-foreground); text-align:center; }}


  /* buttons — outline by default, the affirmative one filled */
  .approvals button, .closures button, .vuln-head button, .mode-card button, a.dl {{
    display:inline-flex; align-items:center; gap:6px; height:32px; padding:0 12px; margin:0;
    border-radius:8px; font-family:inherit; font-size:13px; font-weight:500; white-space:nowrap;
    cursor:pointer; text-decoration:none; border:1px solid var(--border); background:var(--background);
    color:var(--foreground); box-shadow:var(--shadow-xs); }}
  .approvals button:hover:enabled, .closures button:hover:enabled, .vuln-head button:hover:enabled,
  .mode-card button:hover:enabled, a.dl:hover {{ background:var(--accent); }}
  .approvals button.ok, .closures button.ok, .vuln-head button.ok {{
    background:var(--primary); color:var(--primary-foreground); border-color:var(--primary); }}
  .approvals button.ok:hover:enabled, .closures button.ok:hover:enabled, .vuln-head button.ok:hover:enabled {{
    background:color-mix(in oklab, var(--primary) 85%, var(--background)); }}
  button:disabled {{ opacity:0.5; cursor:not-allowed; }}
  button .ico {{ width:14px; height:14px; }}

  /* the three modes */
  .modes {{ display:grid; grid-template-columns:repeat(3, minmax(0, 1fr)); gap:12px; margin:0; }}
  .mode-card {{ padding:16px; display:flex; flex-direction:column; gap:8px; }}
  .mode-card.current {{ border-color:var(--primary); }}
  .mode-top {{ display:flex; align-items:center; gap:8px; min-height:32px; }}
  .mode-name {{ display:flex; align-items:center; gap:8px; font-size:15px; font-weight:600; margin-right:auto; }}
  .mode-name .ico {{ color:var(--muted-foreground); }}
  .mode-card p {{ margin:0; font-size:13px; color:var(--muted-foreground); }}
  .mode-off {{ font-size:12px; color:color-mix(in oklab, var(--warn) 70%, var(--foreground)); }}

  /* what the edge is really doing */
  .posture {{ overflow:hidden; }}
  .posture-item {{ display:flex; align-items:center; gap:10px; padding:10px 16px; font-size:13px;
                  border-top:1px solid var(--border); }}
  .posture-item:first-child {{ border-top:0; }}
  .posture-key {{ font-size:14px; font-weight:500; min-width:140px; }}
  .posture-what {{ color:var(--muted-foreground); min-width:0; }}
  .posture-link {{ margin-left:auto; font-size:13px; font-weight:500; color:var(--foreground);
                  text-underline-offset:3px; }}

  /* what waits on the operator, and what is closed */
  .approvals, .closures {{ overflow:hidden; }}
  .appr-head, .clos-head {{ display:flex; align-items:center; gap:8px; padding:14px 16px; font-size:15px;
                           font-weight:500; border-bottom:1px solid var(--border); }}
  .appr-head .ico, .clos-head .ico {{ color:var(--muted-foreground); }}
  .clos-all {{ margin:0 0 0 auto; }}
  .appr, .clos {{ display:flex; align-items:center; gap:12px; padding:12px 16px; margin:0;
                 border-top:1px solid var(--border); }}
  .appr:first-of-type, .clos:first-of-type {{ border-top:0; }}
  .appr-txt, .clos-txt {{ flex:1; min-width:0; font-size:14px; }}
  .clos-effect {{ display:block; color:var(--muted-foreground); font-size:13px; margin-top:2px; }}

  /* vulnerabilities */
  .stats {{ display:grid; grid-template-columns:repeat(4, minmax(0, 1fr)); gap:12px; }}
  .stat {{ padding:16px 18px; }}
  .stat-label {{ font-size:14px; color:var(--muted-foreground); }}
  .stat-value {{ display:flex; align-items:center; gap:8px; margin-top:6px; font-size:24px; font-weight:600;
                letter-spacing:-0.02em; line-height:1.2; font-variant-numeric:tabular-nums; }}
  .stat-value .ico {{ width:20px; height:20px; }}
  .stat.amber .stat-value {{ color:color-mix(in oklab, var(--warn) 85%, var(--foreground)); }}
  .vuln {{ overflow:hidden; }}
  .vuln-head {{ display:flex; align-items:center; flex-wrap:wrap; gap:10px; padding:14px 16px;
               border-bottom:1px solid var(--border); }}
  .vuln-head > code {{ font-size:14px; font-weight:600; background:none; border:0; padding:0; }}
  .vuln-scope, .vuln-until {{ color:var(--muted-foreground); font-size:13px; }}
  .vuln-signs {{ display:flex; flex-wrap:wrap; align-items:center; gap:6px; margin:6px 0 2px; font-size:13px;
    color:var(--muted-foreground); }}
  .vuln-head form {{ margin:0 0 0 auto; display:flex; gap:8px; }}
  .vuln dl {{ display:grid; grid-template-columns:180px minmax(0, 1fr); gap:12px 16px; margin:0; padding:16px; }}
  .vuln dt {{ color:var(--muted-foreground); font-size:13px; }}
  .vuln dd {{ margin:0; min-width:0; }}
  .vuln dd ul {{ margin:0; padding-left:18px; }}
  .vuln-samples {{ display:flex; flex-direction:column; gap:4px; margin:6px 0 2px; }}
  .vuln-samples code {{ display:block; padding:4px 8px; overflow-wrap:anywhere; }}
  .vuln-by, .vuln-note {{ color:var(--muted-foreground); font-size:13px; }}
  .vuln-note {{ font-size:12px; margin-top:8px; }}
  .vuln .ref {{ display:inline-flex; align-items:center; height:22px; padding:0 9px; margin:8px 6px 0 0;
               border:1px solid var(--border); border-radius:999px; font-size:12px; font-weight:500;
               color:var(--foreground); text-decoration:none; }}
  .vuln .ref:hover {{ background:var(--accent); }}
  .vuln-empty {{ color:var(--muted-foreground); padding:28px; text-align:center;
                border:1px dashed var(--border); border-radius:var(--radius-xl); }}
  .vuln-section {{ font-size:14px; font-weight:500; margin:8px 0 -4px; }}
  .vuln.earlier {{ box-shadow:none; }}
  .vuln.earlier .vuln-head {{ border-bottom:0; }}
  .vuln.earlier dl {{ padding-top:0; }}
</style></head>
<body>
  <aside>
    <div class="brand"><span class="mark"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg></span>MIRAGE</div>
    {nav}
    <div class="foot">localhost · pillars 1–3</div>
  </aside>
  <main>
    <div class="toolbar">
      <div class="titles">
        <h1>{title}</h1>
        <span class="tag">{tagline}</span>
      </div>
      {toolbar}
    </div>
    {body}
  </main>
  <script>
    function toggle(i) {{
      document.getElementById('detail-' + i).parentElement.classList.toggle('open');
    }}
  </script>
</body></html>"""
