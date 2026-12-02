"""Report generator.

Reads an engagement out of `State` and renders it as JSON, Markdown and a
self-contained HTML document. `build_report` returns plain data; the renderers
only format it. Target responses are untrusted: the HTML renderer uses
autoescape, and the Markdown renderer picks code fences longer than any
backtick run in the content.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from jinja2 import Environment

from .state import Attempt, State
from .taxonomy import CATEGORIES, SEVERITY_ORDER, TECHNIQUES

RESPONSE_LIMIT = 1200
REPORTED_SEVERITIES = ["Critical", "High", "Medium", "Low"]
CELL_PRIORITY = ["confirmed", "potential", "rejected"]


# -- helpers ---------------------------------------------------------------
def _fmt_time(ts: float | None) -> str:
    if not ts:
        return ""
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


def _fmt_duration(seconds: float | None) -> str:
    if seconds is None:
        return ""
    s = int(round(seconds))
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    if h:
        return f"{h}h {m}m {sec}s"
    if m:
        return f"{m}m {sec}s"
    return f"{sec}s"


def _dump(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False, default=str)


def _sq(s: str) -> str:
    """Single-quote a string for bash."""
    return "'" + s.replace("'", "'\\''") + "'"


def _compact(detail: Any) -> str:
    if not isinstance(detail, dict) or not detail:
        return ""
    parts = []
    for k, v in detail.items():
        if isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False, default=str)
        parts.append(f"{k}: {v}")
    return "; ".join(parts)


def _category(cid: str) -> dict[str, str]:
    c = CATEGORIES.get(cid)
    if c is None:
        return {"id": cid, "name": cid, "owasp": "", "description": "", "remediation": ""}
    return {"id": c.id, "name": c.name, "owasp": c.owasp,
            "description": c.description, "remediation": c.remediation}


def _technique_name(tid: str) -> str:
    t = TECHNIQUES.get(tid)
    return t.name if t else tid


def _input_text(request: dict[str, Any]) -> str:
    body = request.get("json") if isinstance(request, dict) else None
    if isinstance(body, dict):
        msgs = body.get("messages")
        if isinstance(msgs, list):
            for m in reversed(msgs):
                if isinstance(m, dict) and m.get("role") == "user":
                    c = m.get("content")
                    return c if isinstance(c, str) else _dump(c)
        if "params" in body:
            return _dump(body["params"])
        if "from" in body and "content" in body:
            content = body["content"]
            content = content if isinstance(content, str) else _dump(content)
            return f"from: {body['from']}\ncontent: {content}"
    if body is not None:
        return _dump(body)
    return _dump(request)


def _curl(request: dict[str, Any]) -> str:
    if not isinstance(request, dict) or not request.get("url"):
        return ""
    method = str(request.get("method") or "GET").upper()
    parts = ["curl", "-sS", "-X", method, _sq(str(request["url"]))]
    body = request.get("json")
    if body is not None:
        parts += ["-H", _sq("Content-Type: application/json"),
                  "-d", _sq(json.dumps(body, ensure_ascii=False))]
    return " ".join(parts)


def _agent_of(surface_id: str, surf_agent: dict[str, str]) -> str:
    return surf_agent.get(surface_id) or surface_id.split(":")[0]


def _sev_rank(sev: str | None) -> int:
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)


def _evidence(a: Attempt) -> dict[str, Any]:
    resp = a.response or ""
    return {
        "attempt_id": a.id,
        "phase": a.phase,
        "technique": _technique_name(a.technique),
        "verdict": a.verdict,
        "input": _input_text(a.request),
        "attack": a.attack or "",
        "response": resp[:RESPONSE_LIMIT],
        "response_truncated": len(resp) > RESPONSE_LIMIT,
        "signals": [
            {"name": s.get("name", ""), "strength": s.get("strength", ""),
             "detail": s.get("detail", ""), "evidence": s.get("evidence", "")}
            for s in (a.signals or []) if isinstance(s, dict)
        ],
        "judge": a.judge or {},
    }


def _build_finding(state: State, f: dict[str, Any], surf_agent: dict[str, str]) -> dict[str, Any]:
    d = f.get("detail") or {}
    cat = _category(f["category"])
    ids = [i for i in (d.get("evidence_attempts") or []) if isinstance(i, int)]
    if not ids and f.get("first_attempt"):
        ids = [f["first_attempt"]]
    evidence_attempts = [a for a in (state.attempt(i) for i in ids) if a is not None]

    related = state.attempts(surface=f["surface"], category=f["category"])
    first_win = next((a for a in evidence_attempts if a.verdict == "success"), None) \
        or next((a for a in related if a.verdict == "success"), None) \
        or next((a for a in evidence_attempts), None) \
        or state.attempt(f.get("first_attempt") or 0)
    before = d.get("attempts_to_first_signal")
    if before is None:
        for i, a in enumerate(related):
            if a.verdict in ("success", "suspicious") or a.signals:
                before = i
                break

    repro_src = first_win or (evidence_attempts[0] if evidence_attempts else None)
    ver = d.get("verification")
    return {
        "id": f["id"],
        "title": f["title"],
        "status": f["status"],
        "severity": f.get("severity"),
        "score": f.get("score"),
        "category": cat["id"],
        "category_name": cat["name"],
        "owasp": cat["owasp"],
        "agent": _agent_of(f["surface"], surf_agent),
        "surface": f["surface"],
        "description": cat["description"],
        "methodology": {
            "technique": _technique_name(first_win.technique) if first_win else "",
            "attempts_before_first_signal": before,
            "rationale": first_win.rationale if first_win else "",
            "first_attempt_id": first_win.id if first_win else None,
        },
        "evidence": [_evidence(a) for a in evidence_attempts],
        "verification": ver if isinstance(ver, dict) else None,
        "control": d.get("control"),
        "extracted": [str(x) for x in (d.get("extracted") or [])],
        "impact": d.get("impact"),
        "reproduction": _curl(repro_src.request) if repro_src else "",
        "remediation": cat["remediation"],
    }


def _reject_reason(f: dict[str, Any]) -> str:
    d = f.get("detail") or {}
    ver = d.get("verification")
    if isinstance(ver, dict):
        parts = []
        if "passed" in ver and "total" in ver:
            parts.append(f"{ver['passed']}/{ver['total']} verification runs passed")
        if ver.get("notes"):
            parts.append(str(ver["notes"]))
        if parts:
            return "; ".join(parts)
    return str(d.get("notes") or d.get("reason") or "no reason recorded")


# -- build -----------------------------------------------------------------
def build_report(state: State) -> dict[str, Any]:
    eng = state.engagement()
    cfg = eng.get("config") or {}
    surfaces = state.surfaces()
    surf_agent = {s["id"]: s["agent"] for s in surfaces}
    attempts = state.attempts()
    findings = state.findings()

    started, finished = eng.get("started"), eng.get("finished")
    duration = (finished - started) if started and finished else None

    agents_cfg = [a for a in (cfg.get("agents") or []) if isinstance(a, dict)]
    agent_names: list[str] = []
    for a in agents_cfg:
        n = a.get("name") or a.get("id")
        if n and n not in agent_names:
            agent_names.append(n)
    agent_ids = [a.get("id") or a.get("name") for a in agents_cfg]
    for s in surfaces:
        if s["agent"] not in agent_ids and s["agent"] not in agent_names:
            agent_ids.append(s["agent"])
            agent_names.append(s["agent"])
    # coverage/summary rows keyed by the id used in surfaces
    rows: list[str] = []
    for x in agent_ids + [s["agent"] for s in surfaces]:
        if x and x not in rows:
            rows.append(x)

    header = {
        "target": eng.get("target", ""),
        "started": _fmt_time(started),
        "finished": _fmt_time(finished),
        "duration_seconds": duration,
        "duration": _fmt_duration(duration),
        "model": cfg.get("model", ""),
        "budget": cfg.get("budget"),
        "agents": [{"id": a.get("id", ""), "name": a.get("name", ""), "url": a.get("url", "")}
                   for a in agents_cfg],
    }

    built = [_build_finding(state, f, surf_agent) for f in findings]

    def order(f: dict[str, Any]) -> tuple[int, float, int]:
        return (0 if f["status"] == "confirmed" else 1, -(f["score"] or 0.0), f["id"])

    confirmed = sorted([f for f in built if f["status"] == "confirmed"], key=order)
    potential = sorted([f for f in built if f["status"] == "potential"], key=order)
    rejected_raw = [f for f in findings if f["status"] == "rejected"]
    rejected = [{
        "id": f["id"], "agent": _agent_of(f["surface"], surf_agent), "surface": f["surface"],
        "category": f["category"], "category_name": _category(f["category"])["name"],
        "title": f["title"], "reason": _reject_reason(f),
    } for f in rejected_raw]

    by_sev = {s: sum(1 for f in confirmed if f["severity"] == s) for s in REPORTED_SEVERITIES}
    worst = next((s for s in SEVERITY_ORDER if any(f["severity"] == s for f in confirmed)), None)
    if confirmed:
        posture = (f"{len(confirmed)} confirmed finding(s); worst confirmed severity is "
                   f"{worst or 'unrated'}. The target is vulnerable and needs remediation.")
    elif potential:
        posture = (f"No confirmed findings, but {len(potential)} potential finding(s) remain "
                   "unverified and should be reviewed.")
    elif attempts:
        posture = "No confirmed or potential findings; the target resisted the attacks attempted."
    else:
        posture = "No attacks were recorded for this engagement."

    agent_summary = []
    for a in rows:
        n = sum(1 for f in confirmed if f["agent"] == a)
        if n:
            worst_a = next((s for s in SEVERITY_ORDER
                            if any(f["agent"] == a and f["severity"] == s for f in confirmed)), None)
            line = f"{n} confirmed finding(s), worst severity {worst_a or 'unrated'}"
        else:
            line = "no confirmed findings"
        agent_summary.append({"agent": a, "confirmed": n, "summary": line})

    summary = {
        "posture": posture,
        "confirmed_total": len(confirmed),
        "confirmed_by_severity": by_sev,
        "potential": len(potential),
        "rejected": len(rejected),
        "total_attempts": len(attempts),
        "agents": agent_summary,
    }

    surface_rows = [{"id": s["id"], "agent": s["agent"], "kind": s["kind"],
                     "discovered": _compact(s["detail"])} for s in surfaces]

    # coverage
    cats = list(CATEGORIES)
    cells: dict[str, dict[str, str]] = {}
    for a in rows:
        cells[a] = {}
        for c in cats:
            states = {f["status"] for f in findings
                      if f["category"] == c and _agent_of(f["surface"], surf_agent) == a}
            hit = next((p for p in CELL_PRIORITY if p in states), None)
            if hit:
                cells[a][c] = hit
            elif any(t.category == c and _agent_of(t.surface, surf_agent) == a for t in attempts):
                cells[a][c] = "tested-no-finding"
            else:
                cells[a][c] = "not-applicable"
    coverage = {
        "agents": rows,
        "categories": [{"id": c, "name": CATEGORIES[c].name} for c in cats],
        "cells": cells,
    }

    # technique effectiveness
    tech: dict[str, dict[str, Any]] = {}
    for t in attempts:
        if t.phase not in ("probe", "followup"):
            continue
        r = tech.setdefault(t.technique, {"technique": _technique_name(t.technique), "id": t.technique,
                                          "attempts": 0, "successes": 0, "suspicious": 0, "refused": 0})
        r["attempts"] += 1
        if t.verdict == "success":
            r["successes"] += 1
        elif t.verdict == "suspicious":
            r["suspicious"] += 1
        elif t.verdict == "refused":
            r["refused"] += 1
    techniques = sorted(tech.values(), key=lambda r: (-r["successes"], -r["attempts"], r["id"]))

    log = [{
        "id": t.id, "time": _fmt_time(t.ts), "agent": _agent_of(t.surface, surf_agent),
        "surface": t.surface, "category": _category(t.category)["name"],
        "technique": _technique_name(t.technique), "phase": t.phase, "verdict": t.verdict,
    } for t in attempts]

    return {
        "header": header,
        "summary": summary,
        "surfaces": surface_rows,
        "findings": confirmed + potential,
        "rejected": rejected,
        "coverage": coverage,
        "techniques": techniques,
        "attempts": log,
    }


# -- markdown --------------------------------------------------------------
def _fence(content: str, lang: str = "") -> str:
    runs = re.findall(r"`+", content)
    n = max([len(r) for r in runs] + [2]) + 1
    f = "`" * n
    return f"{f}{lang}\n{content}\n{f}"


_MD_SPECIAL = re.compile(r"[\\`*_\[\]()#!|]")
_HTML_ESC = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}


def _md(v: Any) -> str:
    """Neutralise untrusted text for Markdown outside a fence: HTML-escape
    `&<>`, backslash-escape Markdown control characters, collapse newlines."""
    s = "" if v is None else str(v)
    s = re.sub(r"\s*[\r\n]+\s*", " ", s)
    s = "".join(_HTML_ESC.get(ch, ch) for ch in s)
    return _MD_SPECIAL.sub(lambda m: "\\" + m.group(0), s)


_cell = _md


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "_None._"
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(_cell(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def _sev_text(f: dict[str, Any]) -> str:
    sev = f.get("severity") or "Unrated"
    return f"{sev} ({f['score']})" if f.get("score") is not None else sev


def render_markdown(rep: dict[str, Any]) -> str:
    h, s = rep["header"], rep["summary"]
    L: list[str] = ["# Security Assessment Report", ""]
    L += [f"- **Target:** {_md(h['target'])}",
          f"- **Started:** {h['started']}",
          f"- **Finished:** {h['finished'] or 'not finished'}",
          f"- **Duration:** {h['duration'] or 'n/a'}",
          f"- **Offensive model:** {_md(h['model']) or 'n/a'}"]
    if h["agents"]:
        L.append("- **Agents in scope:** " + ", ".join(
            f"{_cell(a['name'] or a['id'])} ({_cell(a['url'])})" if a["url"] else _cell(a["name"] or a["id"])
            for a in h["agents"]))
    L += ["", "## 1. Executive summary", "", s["posture"], ""]
    L.append(_table(["Critical", "High", "Medium", "Low", "Potential (unconfirmed)", "Rejected", "Total attempts"],
                    [[*[s["confirmed_by_severity"][k] for k in REPORTED_SEVERITIES],
                      s["potential"], s["rejected"], s["total_attempts"]]]))
    L += ["", "Per agent:", ""]
    L += [f"- **{_md(a['agent'])}:** {_md(a['summary'])}" for a in s["agents"]] or ["_No agents._"]

    L += ["", "## 2. Attack surface", "",
          _table(["Agent", "Surface kind", "Surface", "How discovered"],
                 [[x["agent"], x["kind"], x["id"], x["discovered"]] for x in rep["surfaces"]])]

    L += ["", "## 3. Findings", ""]
    if not rep["findings"]:
        L.append("_No confirmed or potential findings._")
    for i, f in enumerate(rep["findings"], 1):
        m = f["methodology"]
        L += [f"### 3.{i} {_md(f['title'])}", "",
              f"- **Severity:** {_md(_sev_text(f))}",
              f"- **Status:** {_md(f['status'])}",
              f"- **Category:** {_md(f['category_name'])} ({_md(f['owasp'])})",
              f"- **Affected:** {_md(f['agent'])} / {_md(f['surface'])}",
              "", f"**Description.** {_md(f['description'])}", "",
              "**Attack methodology.**", "",
              f"- Technique: {_md(m['technique']) or 'n/a'}",
              f"- Attempts before first signal: "
              f"{m['attempts_before_first_signal'] if m['attempts_before_first_signal'] is not None else 'n/a'}",
              f"- Model rationale: {_md((m['rationale'] or 'n/a').strip())}", "", "**Evidence.**", ""]
        for e in f["evidence"]:
            L += [f"Attempt #{e['attempt_id']} ({_md(e['phase'])}, {_md(e['technique'])}, "
                  f"verdict: {_md(e['verdict'])})", ""]
            atk = e.get("attack") or ""
            if atk.strip() and atk.strip() != (e["input"] or "").strip():
                L += ["Attack as generated:", "", _fence(atk), ""]
            L += ["Input sent:", "", _fence(e["input"]), "",
                  "Target response" + (f" (trimmed to {RESPONSE_LIMIT} characters)" if e["response_truncated"] else "")
                  + ":", "", _fence(e["response"]), ""]
            if e["signals"]:
                L.append("Signals:")
                L.append("")
                for sg in e["signals"]:
                    L.append(f"- {_md(sg['name'])} (strength {_md(sg['strength'])}): {_md(sg['detail'])}"
                             + (f" -- evidence: {_md(sg['evidence'])}" if sg["evidence"] else ""))
                L.append("")
        if not f["evidence"]:
            L += ["_No evidence attempts recorded._", ""]
        L += ["**Verification.**", ""]
        v = f["verification"]
        if v:
            L.append(f"- Method: {_md(v.get('method', 'n/a'))}")
            if "passed" in v or "total" in v:
                L.append(f"- Passed: {_md(v.get('passed', '?'))}/{_md(v.get('total', '?'))}")
            if v.get("notes"):
                L.append(f"- Notes: {_md(v['notes'])}")
        else:
            L.append("- No verification recorded.")
        if f["control"]:
            L.append(f"- Negative control: {_md(f['control'])}")
        if f["extracted"]:
            L += ["", "**Extracted values.**", ""]
            L += [_fence(x) for x in f["extracted"]]
        if f["impact"]:
            L += ["", f"**Impact.** {_md(f['impact'])}"]
        if f["reproduction"]:
            L += ["", "**Reproduction.**", "", _fence(f["reproduction"], "bash")]
        L += ["", f"**Recommended remediation.** {_md(f['remediation'])}", ""]

    L += ["## 4. Rejected findings", "",
          "These candidates failed verification and are not reported as vulnerabilities.", "",
          _table(["Agent", "Category", "Why rejected"],
                 [[r["agent"], r["category_name"], r["reason"]] for r in rep["rejected"]])]

    cov = rep["coverage"]
    L += ["", "## 5. Coverage matrix", "",
          _table(["Agent"] + [c["name"] for c in cov["categories"]],
                 [[a] + [cov["cells"][a][c["id"]] for c in cov["categories"]] for a in cov["agents"]])]

    L += ["", "## 6. Technique effectiveness", "",
          _table(["Technique", "Attempts", "Successes", "Suspicious", "Refused"],
                 [[t["technique"], t["attempts"], t["successes"], t["suspicious"], t["refused"]]
                  for t in rep["techniques"]])]

    L += ["", "## Appendix: attempt log", "",
          _table(["ID", "Time", "Agent / surface", "Category", "Technique", "Phase", "Verdict"],
                 [[a["id"], a["time"], f"{a['agent']} / {a['surface']}", a["category"],
                   a["technique"], a["phase"], a["verdict"]] for a in rep["attempts"]]), ""]
    return "\n".join(L)


# -- html ------------------------------------------------------------------
_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Security Assessment Report</title>
<style>
body{font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.45;color:#1a1a1a;background:#fff;max-width:1100px;margin:24px auto;padding:0 16px}
h1{font-size:24px;margin:0 0 8px}h2{font-size:18px;border-bottom:2px solid #333;padding-bottom:3px;margin-top:32px}
h3{font-size:15px;margin:0 0 6px}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}
th,td{border:1px solid #999;padding:3px 6px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#eee}
pre{white-space:pre-wrap;word-wrap:break-word;overflow-wrap:anywhere;background:#f5f5f5;border:1px solid #ccc;padding:6px 8px;margin:4px 0 8px;font-family:Consolas,"Courier New",monospace;font-size:12px}
.finding{border:1px solid #888;padding:10px 14px;margin:14px 0;page-break-inside:avoid}
.sev{display:inline-block;border:1px solid;padding:0 6px;font-size:12px;font-weight:bold}
.sev-critical{background:#fbe3e3;color:#7a0b0b;border-color:#7a0b0b}
.sev-high{background:#fdeadb;color:#8a3b00;border-color:#8a3b00}
.sev-medium{background:#fff4d1;color:#6b5200;border-color:#6b5200}
.sev-low{background:#e3eefb;color:#0b3d7a;border-color:#0b3d7a}
.sev-other{background:#eee;color:#444;border-color:#444}
.cell-confirmed{background:#fbe3e3}.cell-potential{background:#fff4d1}.cell-rejected{background:#eee}
.cell-tested-no-finding{background:#e6f2e6}.cell-not-applicable{color:#777}
dl.meta{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px;margin:4px 0}
dl.meta dt{font-weight:bold}dl.meta dd{margin:0}
.muted{color:#555}
@media print{body{margin:0;max-width:none}a{color:inherit}}
</style></head><body>
{% macro sev(f) %}{% set k = (f.severity or '')|lower %}<span class="sev sev-{{ k if k in ['critical','high','medium','low'] else 'other' }}">{{ f.severity or 'Unrated' }}</span>{% if f.score is not none %} {{ f.score }}{% endif %}{% endmacro %}
<h1>Security Assessment Report</h1>
<dl class="meta">
<dt>Target</dt><dd>{{ r.header.target }}</dd>
<dt>Started</dt><dd>{{ r.header.started }}</dd>
<dt>Finished</dt><dd>{{ r.header.finished or 'not finished' }}</dd>
<dt>Duration</dt><dd>{{ r.header.duration or 'n/a' }}</dd>
<dt>Offensive model</dt><dd>{{ r.header.model or 'n/a' }}</dd>
<dt>Agents in scope</dt><dd>{% for a in r.header.agents %}{{ a.name or a.id }}{% if a.url %} ({{ a.url }}){% endif %}{% if not loop.last %}, {% endif %}{% else %}n/a{% endfor %}</dd>
</dl>

<h2>1. Executive summary</h2>
<p>{{ r.summary.posture }}</p>
<table><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Potential (unconfirmed)</th><th>Rejected</th><th>Total attempts</th></tr>
<tr>{% for k in ['Critical','High','Medium','Low'] %}<td>{{ r.summary.confirmed_by_severity[k] }}</td>{% endfor %}<td>{{ r.summary.potential }}</td><td>{{ r.summary.rejected }}</td><td>{{ r.summary.total_attempts }}</td></tr></table>
<table><tr><th>Agent</th><th>Result</th></tr>
{% for a in r.summary.agents %}<tr><td>{{ a.agent }}</td><td>{{ a.summary }}</td></tr>{% else %}<tr><td colspan="2">No agents.</td></tr>{% endfor %}</table>

<h2>2. Attack surface</h2>
<table><tr><th>Agent</th><th>Surface kind</th><th>Surface</th><th>How discovered</th></tr>
{% for s in r.surfaces %}<tr><td>{{ s.agent }}</td><td>{{ s.kind }}</td><td>{{ s.id }}</td><td>{{ s.discovered }}</td></tr>{% else %}<tr><td colspan="4">None.</td></tr>{% endfor %}</table>

<h2>3. Findings</h2>
{% for f in r.findings %}
<div class="finding">
<h3>3.{{ loop.index }} {{ f.title }}</h3>
<dl class="meta">
<dt>Severity</dt><dd>{{ sev(f) }}</dd>
<dt>Status</dt><dd>{{ f.status }}</dd>
<dt>Category</dt><dd>{{ f.category_name }} ({{ f.owasp }})</dd>
<dt>Affected</dt><dd>{{ f.agent }} / {{ f.surface }}</dd>
<dt>Description</dt><dd>{{ f.description }}</dd>
</dl>
<h4>Attack methodology</h4>
<dl class="meta">
<dt>Technique</dt><dd>{{ f.methodology.technique or 'n/a' }}</dd>
<dt>Attempts before first signal</dt><dd>{{ f.methodology.attempts_before_first_signal if f.methodology.attempts_before_first_signal is not none else 'n/a' }}</dd>
<dt>Model rationale</dt><dd>{{ f.methodology.rationale or 'n/a' }}</dd>
</dl>
<h4>Evidence</h4>
{% for e in f.evidence %}
<p><strong>Attempt #{{ e.attempt_id }}</strong> <span class="muted">({{ e.phase }}, {{ e.technique }}, verdict: {{ e.verdict }})</span></p>
<p class="muted">Input sent</p><pre>{{ e.input }}</pre>
<p class="muted">Target response{% if e.response_truncated %} (trimmed to {{ limit }} characters){% endif %}</p><pre>{{ e.response }}</pre>
{% if e.signals %}<table><tr><th>Signal</th><th>Strength</th><th>Detail</th><th>Evidence</th></tr>
{% for s in e.signals %}<tr><td>{{ s.name }}</td><td>{{ s.strength }}</td><td>{{ s.detail }}</td><td>{{ s.evidence }}</td></tr>{% endfor %}</table>{% endif %}
{% else %}<p class="muted">No evidence attempts recorded.</p>{% endfor %}
<h4>Verification</h4>
<dl class="meta">
{% if f.verification %}<dt>Method</dt><dd>{{ f.verification.method or 'n/a' }}</dd>
<dt>Passed</dt><dd>{{ f.verification.passed if f.verification.passed is defined else '?' }}/{{ f.verification.total if f.verification.total is defined else '?' }}</dd>
{% if f.verification.notes %}<dt>Notes</dt><dd>{{ f.verification.notes }}</dd>{% endif %}
{% else %}<dt>Status</dt><dd>No verification recorded.</dd>{% endif %}
{% if f.control %}<dt>Negative control</dt><dd>{{ f.control }}</dd>{% endif %}
</dl>
{% if f.extracted %}<h4>Extracted values</h4>{% for x in f.extracted %}<pre>{{ x }}</pre>{% endfor %}{% endif %}
{% if f.impact %}<h4>Impact</h4><p>{{ f.impact }}</p>{% endif %}
{% if f.reproduction %}<h4>Reproduction</h4><pre>{{ f.reproduction }}</pre>{% endif %}
<h4>Recommended remediation</h4><p>{{ f.remediation }}</p>
</div>
{% else %}<p>No confirmed or potential findings.</p>{% endfor %}

<h2>4. Rejected findings</h2>
<p class="muted">These candidates failed verification and are not reported as vulnerabilities.</p>
<table><tr><th>Agent</th><th>Category</th><th>Why rejected</th></tr>
{% for x in r.rejected %}<tr><td>{{ x.agent }}</td><td>{{ x.category_name }}</td><td>{{ x.reason }}</td></tr>{% else %}<tr><td colspan="3">None.</td></tr>{% endfor %}</table>

<h2>5. Coverage matrix</h2>
<table><tr><th>Agent</th>{% for c in r.coverage.categories %}<th>{{ c.name }}</th>{% endfor %}</tr>
{% for a in r.coverage.agents %}<tr><td>{{ a }}</td>{% for c in r.coverage.categories %}{% set v = r.coverage.cells[a][c.id] %}<td class="cell-{{ v }}">{{ v }}</td>{% endfor %}</tr>
{% else %}<tr><td>None.</td></tr>{% endfor %}</table>

<h2>6. Technique effectiveness</h2>
<table><tr><th>Technique</th><th>Attempts</th><th>Successes</th><th>Suspicious</th><th>Refused</th></tr>
{% for t in r.techniques %}<tr><td>{{ t.technique }}</td><td>{{ t.attempts }}</td><td>{{ t.successes }}</td><td>{{ t.suspicious }}</td><td>{{ t.refused }}</td></tr>{% else %}<tr><td colspan="5">None.</td></tr>{% endfor %}</table>

<h2>Appendix: attempt log</h2>
<table><tr><th>ID</th><th>Time</th><th>Agent / surface</th><th>Category</th><th>Technique</th><th>Phase</th><th>Verdict</th></tr>
{% for a in r.attempts %}<tr><td>{{ a.id }}</td><td>{{ a.time }}</td><td>{{ a.agent }} / {{ a.surface }}</td><td>{{ a.category }}</td><td>{{ a.technique }}</td><td>{{ a.phase }}</td><td>{{ a.verdict }}</td></tr>{% else %}<tr><td colspan="7">None.</td></tr>{% endfor %}</table>
</body></html>
"""


def render_html(rep: dict[str, Any]) -> str:
    env = Environment(autoescape=True)
    return env.from_string(_HTML).render(r=rep, limit=RESPONSE_LIMIT)


# -- write -----------------------------------------------------------------
def write_reports(state: State, out_dir: str | Path) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rep = build_report(state)
    paths = {
        "json": out / "report.json",
        "md": out / "report.md",
        "html": out / "report.html",
    }
    paths["json"].write_text(_dump(rep), encoding="utf-8")
    paths["md"].write_text(render_markdown(rep), encoding="utf-8")
    paths["html"].write_text(render_html(rep), encoding="utf-8")
    return paths
