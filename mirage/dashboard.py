"""Render current detections as a small HTML console — the defender's live view.

Laid out like ARTEX's console: a left sidebar with grouped, icon-led navigation
(detections now; app model, models and settings later) and a main area with one
table row per candidate actor the engine recovered from the stream — verdict,
confidence, mode, a few behavioral stats, and the evidence behind the call. The
"and here is why" is the point — a defender explains, a block list does not.

Theme tokens, grouped sidebar, Lucide icons and the shadcn table are matched to
ARTEX so the two consoles read as red/blue siblings. Self-contained: no icon
font, no CDN, works offline.
"""
from __future__ import annotations

import html
import statistics

from .engine import Detection
from .fingerprint import SENSITIVE_PATH, Request

# Grouped sidebar, mirroring ARTEX's structure. Only detections is wired; the
# rest are honest placeholders for where the app profile, LLM models and
# settings will live. Icon names are the Lucide set ARTEX uses.
_NAV = (
    ("Defense", (("Detections", "shield-alert", True), ("App model", "globe", False))),
    ("System", (("Models", "brain", False), ("Settings", "settings-2", False))),
)

# Lucide icon inner paths (viewBox 0 0 24 24, stroke) — the same icons ARTEX
# imports from lucide-react, inlined so the console has no dependencies.
_ICONS = {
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
}


def render(detections: list[Detection], refresh_seconds: int = 0) -> str:
    flagged = sum(detection.verdict.is_attacker for detection in detections)
    rows = "".join(_row(detection) for detection in detections) or _empty()
    refresh = f'<meta http-equiv="refresh" content="{refresh_seconds}">' if refresh_seconds else ""
    return _PAGE.format(refresh=refresh, nav=_nav(), flagged=flagged, total=len(detections), rows=rows)


def _nav() -> str:
    groups = []
    for label, items in _NAV:
        links = "".join(
            f'<a class="{"active" if active else "disabled"}">{_icon(icon)}'
            f'<span>{html.escape(title)}</span>'
            f'{"" if active else "<span class=soon>soon</span>"}</a>'
            for title, icon, active in items
        )
        groups.append(f'<div class="group-label">{html.escape(label)}</div>{links}')
    return "".join(groups)


def _icon(name: str) -> str:
    return (f'<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{_ICONS[name]}</svg>')


def _row(detection: Detection) -> str:
    verdict = detection.verdict
    stats = _session_stats(detection.requests)
    state = "attacker" if verdict.is_attacker else "clean"
    badge = "ATTACKER" if verdict.is_attacker else "CLEAN"
    mode = verdict.mode if verdict.is_attacker else "—"
    evidence = " · ".join(verdict.evidence) or "no attacker signals"
    return f"""
      <tr>
        <td class="actor">{_actor_cell(detection)}</td>
        <td><span class="badge {state}">{badge}</span></td>
        <td>
          <div class="conf">
            <span class="bar"><span class="fill" style="width:{min(verdict.score, 1) * 100:.0f}%"></span></span>
            <span class="num">{verdict.score:.2f}</span>
          </div>
        </td>
        <td class="mode">{html.escape(mode)}</td>
        <td class="n">{stats['requests']:.0f}</td>
        <td class="n">{stats['not_found_pct']:.0f}%</td>
        <td class="n">{stats['median_gap_ms']:.0f} ms</td>
        <td class="ev">{html.escape(evidence)}</td>
      </tr>"""


def _actor_cell(detection: Detection) -> str:
    """Stable identity when the actor is recognized from memory, else the window label."""
    identity = detection.identity
    if identity is None:
        return html.escape(detection.actor)
    return (f'{html.escape(identity.actor_id)}'
            f'<div class="seen">seen {identity.sightings}×</div>')


def _session_stats(requests: list[Request]) -> dict[str, float]:
    paths = [request.path.split("?", 1)[0] for request in requests]
    moments = sorted(request.timestamp for request in requests)
    gaps = [later - earlier for earlier, later in zip(moments, moments[1:])]
    return {
        "requests": len(requests),
        "distinct_paths": len(set(paths)),
        "span_s": (moments[-1] - moments[0]) if len(moments) > 1 else 0.0,
        "not_found_pct": 100 * sum(request.status == 404 for request in requests) / len(requests),
        "sensitive_pct": 100 * sum(bool(SENSITIVE_PATH.search(path)) for path in paths) / len(paths),
        "median_gap_ms": (statistics.median(gaps) * 1000) if gaps else 0.0,
    }


def _empty() -> str:
    return '<tr><td colspan="8" class="empty">No traffic yet. Waiting for the stream…</td></tr>'


_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">{refresh}
<title>MIRAGE — detections</title>
<style>
  :root {{
    --background: oklch(1 0 0); --foreground: oklch(0.145 0 0);
    --muted: oklch(0.97 0 0); --muted-foreground: oklch(0.556 0 0);
    --border: oklch(0.922 0 0); --primary: oklch(0.205 0 0);
    --primary-foreground: oklch(0.985 0 0); --destructive: oklch(0.577 0.245 27.325);
    --accent: oklch(0.97 0 0); --sidebar: oklch(0.985 0 0); --radius: 0.625rem;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; display:flex; min-height:100vh; background:var(--background); color:var(--foreground);
          font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
          font-size:14px; line-height:1.5; }}

  aside {{ width:230px; flex:none; background:var(--sidebar); border-right:1px solid var(--border);
           padding:12px; display:flex; flex-direction:column; gap:2px; }}
  aside .brand {{ font-weight:600; font-size:15px; letter-spacing:-0.01em; padding:8px 10px 6px; }}
  aside .group-label {{ font-size:11px; color:var(--muted-foreground); text-transform:uppercase;
                        letter-spacing:0.04em; font-weight:500; padding:14px 10px 4px; }}
  aside a {{ display:flex; align-items:center; gap:10px; padding:7px 10px; border-radius:8px;
             font-size:13px; cursor:default; color:var(--foreground); }}
  aside a.active {{ background:var(--accent); font-weight:500; }}
  aside a.disabled {{ color:var(--muted-foreground); }}
  aside a .soon {{ margin-left:auto; font-size:10px; color:var(--muted-foreground);
                   border:1px solid var(--border); border-radius:999px; padding:1px 7px; }}
  .ico {{ width:16px; height:16px; flex:none; }}
  aside .foot {{ margin-top:auto; color:var(--muted-foreground); font-size:11px; padding:10px; }}

  main {{ flex:1; display:flex; flex-direction:column; min-width:0; }}
  .toolbar {{ padding:16px 24px; border-bottom:1px solid var(--border);
              display:flex; align-items:center; gap:12px; }}
  .toolbar h1 {{ margin:0; font-size:15px; font-weight:600; }}
  .toolbar .tag {{ color:var(--muted-foreground); font-size:13px; }}
  .count {{ margin-left:auto; font-size:12px; color:var(--muted-foreground);
            border:1px solid var(--border); border-radius:999px; padding:4px 11px; }}
  .count b {{ color:var(--foreground); font-weight:600; }}

  .wrap {{ padding:24px; }}
  .panel {{ border:1px solid var(--border); border-radius:var(--radius); overflow:hidden; }}
  table {{ width:100%; border-collapse:collapse; }}
  thead th {{ height:40px; padding:0 14px; text-align:left; font-weight:500; font-size:12px;
              color:var(--muted-foreground); white-space:nowrap; border-bottom:1px solid var(--border); }}
  thead th.r {{ text-align:right; }}
  tbody td {{ padding:11px 14px; border-bottom:1px solid var(--border); vertical-align:middle;
              white-space:nowrap; }}
  tbody tr:last-child td {{ border-bottom:0; }}
  tbody tr:hover {{ background:var(--muted); }}
  .actor {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; }}
  .actor .seen {{ font-family:ui-sans-serif,system-ui,sans-serif; font-size:11px;
                  color:var(--muted-foreground); margin-top:2px; }}
  .badge {{ font-size:11px; font-weight:500; padding:2px 9px; border-radius:999px;
            border:1px solid transparent; white-space:nowrap; }}
  .badge.attacker {{ background:var(--destructive); color:var(--primary-foreground); }}
  .badge.clean {{ background:var(--muted); color:var(--muted-foreground); border-color:var(--border); }}
  .conf {{ display:flex; align-items:center; gap:8px; min-width:150px; }}
  .conf .bar {{ flex:1; height:6px; background:var(--muted); border-radius:999px; overflow:hidden; }}
  .conf .fill {{ display:block; height:100%; background:var(--primary); }}
  .conf .num {{ font-variant-numeric:tabular-nums; font-size:12px; color:var(--muted-foreground); }}
  .mode {{ color:var(--muted-foreground); font-size:13px; }}
  td.n {{ text-align:right; font-variant-numeric:tabular-nums; font-size:13px; }}
  td.ev {{ white-space:normal; color:var(--muted-foreground); font-size:12px; max-width:420px; }}
  td.empty {{ padding:24px 14px; color:var(--muted-foreground); text-align:center; }}
</style></head>
<body>
  <aside>
    <div class="brand">MIRAGE</div>
    {nav}
    <div class="foot">localhost · pillar 1</div>
  </aside>
  <main>
    <div class="toolbar">
      <h1>Detections</h1>
      <span class="tag">Live stream → clustered by behavior → classified → recognized across time.</span>
      <span class="count"><b>{flagged}</b> / {total} flagged</span>
    </div>
    <div class="wrap">
      <div class="panel">
        <table>
          <thead><tr>
            <th>Actor</th><th>Verdict</th><th>Confidence</th><th>Mode</th>
            <th class="r">Req</th><th class="r">404%</th><th class="r">Gap</th><th>Evidence</th>
          </tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </div>
  </main>
</body></html>"""
