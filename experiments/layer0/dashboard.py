"""Render MIRAGE's detections as a small self-contained HTML console.

This is the whole unlabeled path in one view: a flat request log goes in, behavior
clusters it into candidate actors (no identity, no labels), the detector judges
each, and every discovered session becomes an incident card — verdict, confidence,
attack mode, a few behavioral stats, and the evidence behind the call. Exactly
what MIRAGE sees in production: it is handed a stream and must decide for itself
who is who and who is hostile. No server, no dependencies; one HTML file to open.

Minimal light theme, the defender sibling of ARTEX's red console.
"""
from __future__ import annotations

import html
import statistics
import sys

from artex_compare import REAL_CAPTURE, artex_sweep, load_jsonl
from cluster import cluster
from detector import classify
from fingerprint import SENSITIVE_PATH, Request

OUTPUT = sys.argv[1] if len(sys.argv) > 1 else "dashboard.html"


def discover_sessions() -> list[tuple[str, list[Request]]]:
    """Discover candidate actor sessions from the raw capture, unlabeled.

    Two stages, the way production would run: a coarse idle-gap pass first splits
    bursts separated in time (the Layer-0 block vs the ARTEX sweep, hours apart),
    then behavioral clustering un-blends the concurrent actors *inside* a block.
    The Layer-0 block is six tools seconds apart — exactly what clustering is for.
    The ARTEX sweep is one actor alone in its burst; there is nothing to un-blend,
    so it stays whole rather than fragmenting into dozens of pieces.
    """
    sessions = cluster(load_jsonl(REAL_CAPTURE))
    sessions.append(artex_sweep())
    ordered = sorted(sessions, key=lambda session: min(request.timestamp for request in session))
    return [(f"session {index + 1:02d}", session) for index, session in enumerate(ordered)]


def session_stats(requests: list[Request]) -> dict[str, float]:
    paths = [request.path.split("?", 1)[0] for request in requests]
    moments = sorted(request.timestamp for request in requests)
    gaps = [later - earlier for earlier, later in zip(moments, moments[1:])]
    return {
        "requests": len(requests),
        "distinct_paths": len(set(paths)),
        "span_s": (moments[-1] - moments[0]) if len(moments) > 1 else 0.0,
        "not_found_pct": 100 * sum(r.status == 404 for r in requests) / len(requests),
        "sensitive_pct": 100 * sum(bool(SENSITIVE_PATH.search(p)) for p in paths) / len(paths),
        "median_gap_ms": (statistics.median(gaps) * 1000) if gaps else 0.0,
    }


def card(name: str, requests: list[Request]) -> str:
    verdict = classify(requests)
    stats = session_stats(requests)
    state = "attacker" if verdict.is_attacker else "clean"
    badge = "ATTACKER" if verdict.is_attacker else "CLEAN"
    evidence = "".join(f"<li>{html.escape(line)}</li>" for line in verdict.evidence) or "<li>no attacker signals</li>"
    metrics = [
        ("requests", f"{stats['requests']:.0f}"),
        ("distinct paths", f"{stats['distinct_paths']:.0f}"),
        ("span", f"{stats['span_s']:.1f} s"),
        ("404 rate", f"{stats['not_found_pct']:.0f}%"),
        ("sensitive", f"{stats['sensitive_pct']:.0f}%"),
        ("median gap", f"{stats['median_gap_ms']:.0f} ms"),
    ]
    metric_html = "".join(f"<div class='metric'><span>{v}</span><label>{k}</label></div>" for k, v in metrics)
    mode = verdict.mode if verdict.is_attacker else "—"
    return f"""
    <article class="card {state}">
      <header>
        <span class="actor">{html.escape(name)}</span>
        <span class="badge {state}">{badge}</span>
      </header>
      <div class="scorebar"><div class="fill" style="width:{min(verdict.score, 1) * 100:.0f}%"></div></div>
      <div class="scoremeta">confidence {verdict.score:.2f} · mode {html.escape(mode)}</div>
      <div class="metrics">{metric_html}</div>
      <ul class="evidence">{evidence}</ul>
    </article>"""


def render(sessions: list[tuple[str, list[Request]]]) -> str:
    ordered = sorted(sessions, key=lambda item: classify(item[1]).score, reverse=True)
    flagged = sum(classify(requests).is_attacker for _, requests in sessions)
    cards = "".join(card(name, requests) for name, requests in ordered)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MIRAGE — detections</title>
<style>
  :root {{
    --bg: oklch(1 0 0); --fg: oklch(0.145 0 0); --card: oklch(1 0 0);
    --muted: oklch(0.97 0 0); --muted-fg: oklch(0.556 0 0);
    --border: oklch(0.922 0 0); --primary: oklch(0.205 0 0);
    --primary-fg: oklch(0.985 0 0); --destructive: oklch(0.577 0.245 27.325);
    --radius: 0.625rem;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--fg);
          font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
          font-size:14px; line-height:1.5; }}
  header.top {{ padding:18px 24px; border-bottom:1px solid var(--border);
                display:flex; align-items:center; gap:12px; }}
  header.top h1 {{ margin:0; font-size:16px; font-weight:600; letter-spacing:-0.01em; }}
  header.top .tag {{ color:var(--muted-fg); font-size:13px; }}
  .count {{ margin-left:auto; font-size:12px; color:var(--muted-fg);
            border:1px solid var(--border); border-radius:999px; padding:4px 11px; }}
  .count b {{ color:var(--fg); font-weight:600; }}
  main {{ padding:24px; display:grid; gap:12px;
          grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); }}
  .card {{ background:var(--card); border:1px solid var(--border);
           border-radius:var(--radius); padding:16px; }}
  .card header {{ display:flex; align-items:center; justify-content:space-between; margin-bottom:10px; }}
  .actor {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; }}
  .badge {{ font-size:11px; font-weight:500; padding:2px 9px; border-radius:999px;
            border:1px solid transparent; }}
  .badge.attacker {{ background:var(--destructive); color:var(--primary-fg); }}
  .badge.clean {{ background:var(--muted); color:var(--muted-fg); border-color:var(--border); }}
  .scorebar {{ height:6px; background:var(--muted); border-radius:999px; overflow:hidden; }}
  .scorebar .fill {{ height:100%; background:var(--primary); }}
  .scoremeta {{ color:var(--muted-fg); font-size:12px; margin:7px 0 12px; }}
  .metrics {{ display:flex; flex-wrap:wrap; gap:8px 16px; margin-bottom:12px; }}
  .metric span {{ font-weight:600; font-size:13px; }}
  .metric label {{ display:block; color:var(--muted-fg); font-size:11px; }}
  ul.evidence {{ margin:0; padding-left:16px; color:var(--muted-fg); font-size:12px; }}
  ul.evidence li {{ margin:2px 0; }}
</style></head>
<body>
  <header class="top">
    <h1>MIRAGE</h1>
    <span class="tag">Flat log → clustered by behavior → classified. No labels, no identity.</span>
    <span class="count"><b>{flagged}</b> / {len(sessions)} flagged</span>
  </header>
  <main>{cards}</main>
</body></html>"""


def main() -> None:
    sessions = discover_sessions()
    with open(OUTPUT, "w", encoding="utf-8") as handle:
        handle.write(render(sessions))
    flagged = sum(classify(requests).is_attacker for _, requests in sessions)
    print(f"wrote {OUTPUT}: {len(sessions)} sessions discovered, {flagged} flagged attacker")


if __name__ == "__main__":
    main()
