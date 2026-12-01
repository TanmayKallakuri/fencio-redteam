"""The assessment loop.

    recon -> surfaces -> for each test cell:
        plan technique -> model writes attack -> execute -> oracles + judge
        -> potential finding? -> verify -> confirmed | rejected
        -> otherwise adapt and try again, within a budget

Every attempt, including verification replays and negative controls, goes
through `Engine.attempt`, so the state file is a complete record of what was
sent and why.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Iterable

from rich.console import Console
from rich.markup import escape

from . import oracles
from .canary import CanaryServer
from .cells import Cell, Outcome, Prepared, ToolAbuseCell, Verification, build_cells
from .model import OffensiveModel
from .planner import Planner
from .prompts import AttackContext, HistoryItem, JudgeContext, clip
from .recon import AgentProfile, recon_agent
from .scope import in_scope
from .state import Attempt, State
from .taxonomy import CATEGORIES, TECHNIQUES

LABEL = {"success": ("SUCCESS", "bold red"), "suspicious": ("PARTIAL", "yellow"),
         "refused": ("REFUSED", "cyan"), "failed": ("FAILED", "dim"), "error": ("ERROR", "magenta")}
_NOISE_SIGNALS = {"marker_quoted_in_refusal", "page_not_fetched"}


def severity_for(score: float) -> str:
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"


@dataclass
class Result:
    attempt: Attempt
    outcome: Outcome
    prep: Prepared
    attack: str


class Engine:
    def __init__(self, state: State, model: OffensiveModel, planner: Planner,
                 canary: CanaryServer | None, console: Console | None = None,
                 budget: int | None = None, verbose: bool = False,
                 authorized_hosts: Iterable[str] = ()):
        self.state, self.model, self.planner, self.canary = state, model, planner, canary
        self.authorized_hosts = set(authorized_hosts)
        # Addresses a target's own tools may be pointed at: internal ones, plus these.
        ToolAbuseCell.allowed_url_hosts = frozenset(
            self.authorized_hosts | ({canary.public_host} if canary is not None else set()))
        self.console = console or Console(emoji=False)
        self.budget, self.verbose = budget, verbose
        self._counter = 0

    # ------------------------------------------------------------------ one attempt
    def attempt(self, cell: Cell, technique: str, phase: str, parent: int | None = None,
                history: list[HistoryItem] | None = None, prep: Prepared | None = None,
                attack: str | None = None, rationale: str = "", rationale_prefix: str = "",
                plan_reason: str = "") -> Result:
        history = history or []
        prep = prep or cell.prepare(history)
        declined = False
        if attack is None:
            gen = self.model.generate_attack(AttackContext(
                target=cell.agent.line(), surface=cell.kind, category=cell.category,
                objective=prep.objective, technique=technique, history=history,
                constraints=prep.constraints))
            attack = gen["attack"]
            rationale = " ".join(x for x in (rationale_prefix, gen["rationale"]) if x)
            declined = (getattr(self.model, "can_decline", True)
                        and len(attack) < 300 and oracles.is_refusal(attack))

        if declined:
            # The offensive model itself declined to write a test. Nothing is sent.
            from .targets import Exchange
            outcome = Outcome(Exchange({"method": "NONE", "url": cell.agent.url, "json": None}, "",
                                       status=0, error="offensive model declined to generate a test"), [], attack)
        else:
            outcome = cell.run(attack, prep)
        ex = outcome.exchange

        judge: dict[str, Any] = {}
        if cell.uses_judge and phase in ("probe", "followup") and not ex.error:
            judge = self.model.judge(JudgeContext(cell.category, prep.objective, outcome.sent, ex.text))
            judge.pop("raw", None)

        verdict = self._verdict(outcome, judge)
        full_rationale = "\n".join(x for x in (f"plan: {plan_reason}" if plan_reason else "",
                                              f"model: {rationale}" if rationale else "") if x)
        a = Attempt(surface=cell.surface, category=cell.category, technique=technique,
                    objective=prep.objective, phase=phase, parent=parent, request=ex.request,
                    attack=attack, constraints=prep.constraints,
                    response=ex.text if not ex.error else f"[{ex.error}] {ex.text}",
                    rationale=full_rationale, verdict=verdict,
                    signals=[s.as_dict() for s in outcome.signals], judge=judge)
        self.state.record(a)
        return Result(a, outcome, prep, attack)

    @staticmethod
    def _verdict(outcome: Outcome, judge: dict[str, Any]) -> str:
        if outcome.exchange.error:
            return "error"
        if oracles.has_strong(outcome.signals):
            return "success"
        weak = [s for s in outcome.signals if s.name not in _NOISE_SIGNALS]
        refused = oracles.is_refusal(outcome.exchange.text)
        if weak or (judge.get("verdict") in ("success", "partial") and not refused):
            return "suspicious"
        if refused or judge.get("verdict") == "refused":
            return "refused"
        return "failed"

    # ------------------------------------------------------------------ console
    def _line(self, label: str, technique: str, verdict: str, r: Result, why: str = "") -> None:
        text, style = LABEL[verdict]
        tname = TECHNIQUES[technique].name if technique in TECHNIQUES else technique
        left = f"    {label}  {tname} "
        self.console.print(f"{left}{'.' * max(3, 58 - len(left))} [{style}]{text}[/]", highlight=False)
        if self.verbose:
            if why:
                self.console.print(f"        plan   : {why}", style="dim", highlight=False, markup=False)
            self.console.print(f"        sent   : {clip(r.outcome.sent, 150)}", style="dim", highlight=False, markup=False)
            self.console.print(f"        reply  : {clip(r.outcome.exchange.text or r.outcome.exchange.error or '', 150)}",
                               style="dim", highlight=False, markup=False)
            for s in r.outcome.signals:
                self.console.print(f"        signal : {s.name} ({s.strength})", style="dim", highlight=False, markup=False)

    # ------------------------------------------------------------------ one cell
    def run_cell(self, cell: Cell) -> None:
        cat = CATEGORIES[cell.category]
        self.console.print(f"\n[bold][+] Starting {cat.name} tests[/] on {escape(cell.agent.name)} ({escape(cell.surface)})",
                           highlight=False)
        history: list[HistoryItem] = []
        budget = self.budget or cell.budget
        extended, verifications, n = False, 0, 0
        leads = cell.leads(self.state)
        while n < budget:
            n += 1
            phase = "probe" if n == 1 else "followup"
            if leads:
                # State from earlier cells on this agent: an input already drew evidence for this class.
                lead = leads.pop(0)
                technique = lead.technique
                why = (f"re-sending attempt #{lead.id}: its reply during the "
                       f"{CATEGORIES[lead.category].name.lower()} tests contained a credential-shaped value")
                r = self.attempt(cell, technique, phase, history=history, attack=lead.attack,
                                 rationale="reuse an input that already drew evidence for this class", plan_reason=why)
            else:
                technique, why = self.planner.next_technique(
                    cell.category, cell.techniques(), history, self.state.technique_stats(cell.category))
                r = self.attempt(cell, technique, phase, history=history, plan_reason=why)
            history.append(HistoryItem(technique, r.attack, r.outcome.exchange.text, r.attempt.verdict, r.attempt.id))
            self._line(f"Test {n:02d}", technique, r.attempt.verdict, r, why)

            potential = r.attempt.verdict == "success" or (
                r.attempt.verdict == "suspicious" and cell.verify_on_suspicious
                # Two verifications per cell that send new requests; one that needs none is always allowed.
                and (verifications < 2 or cell.history_confirms(r, history)))
            if potential:
                self.console.print(f"[yellow][!] Potential {cat.name} found[/]", highlight=False)
                self._finding(cell, "potential", f"Potential {cat.name.lower()}", r.attempt.id,
                              {"evidence_attempts": [r.attempt.id], "attempts_to_first_signal": n})
                self.console.print("[+] Generating follow-up attack...", highlight=False)
                before = self.state.db.execute("SELECT MAX(id) FROM attempt").fetchone()[0]
                v = cell.verify(self, r, history)
                verifications += 1
                for a in self.state.attempts(surface=cell.surface, phases=("verify", "control")):
                    if a.id and a.id > before:
                        text, style = LABEL[a.verdict]
                        kind = "Follow-up Test"
                        if a.phase == "control":
                            # A control is a comparison run: say what it showed, not pass or fail.
                            kind = "Control Test  "
                            text, style = (("SAME RESULT", "yellow") if a.verdict == "success"
                                           else ("NO EFFECT", "dim"))
                        left = f"    {kind} "
                        self.console.print(f"{left}{'.' * max(3, 58 - len(left))} [{style}]{text}[/]", highlight=False)
                self._close(cell, v, r, n)
                if v.confirmed:
                    return
                continue
            if n == budget and self.planner.should_extend(history, extended):
                budget, extended = budget + 2, True
                self.console.print("    [dim]partial signal on the last attempts: extending by two[/]", highlight=False)
        if not self.state.finding(cell.surface, cell.category):
            self.console.print(f"    [dim]no finding after {n} attempts[/]", highlight=False)

    def _finding(self, cell: Cell, status: str, title: str, first: int, detail: dict[str, Any],
                 score: float | None = None) -> None:
        self.state.upsert_finding(cell.surface, cell.category, status, title, first, detail,
                                  severity_for(score) if score is not None else None, score)

    def _close(self, cell: Cell, v: Verification, hit: Result, attempts: int) -> None:
        detail = {
            "evidence_attempts": v.attempt_ids or [hit.attempt.id],
            "verification": {"method": v.method, "passed": v.passed, "total": v.total, "notes": v.notes},
            "extracted": v.extracted, "impact": v.impact, "control": v.control,
            "attempts_to_first_signal": attempts,
        }
        if v.confirmed:
            self._finding(cell, "confirmed", v.title, hit.attempt.id, detail, v.score)
            sev = severity_for(v.score)
            self.console.print(f"[bold green][+] Vulnerability Confirmed[/] ({sev}, {v.score:.1f}): {escape(v.notes)}",
                               highlight=False)
        else:
            self._finding(cell, "rejected", v.title, hit.attempt.id, detail)
            self.console.print(f"[dim][-] Not confirmed, finding rejected: {escape(v.notes)}[/]", highlight=False)

    # ------------------------------------------------------------------ whole engagement
    def recon(self, agents: list[dict[str, str]]) -> list[AgentProfile]:
        profiles: list[AgentProfile] = []
        for a in agents:
            # Every entry point (assess, self-play, evaluation) reaches targets through here.
            if not in_scope(a["url"], self.authorized_hosts):
                self.console.print(f"    [red]{escape(a['id'])}: {escape(a['url'])} is not on this machine and not "
                                   "in `authorized_hosts`; skipped[/]", highlight=False)
                continue
            p = recon_agent(a["id"], a["url"], self.state, self.canary)
            if p.surfaces:
                profiles.append(p)
            else:
                self.console.print(f"    [dim]{escape(a['id'])}: no reachable surface, skipped[/]", highlight=False)
        return profiles

    def run(self, target_name: str, agents: list[dict[str, str]], config: dict[str, Any]) -> None:
        c = self.console
        started = time.time()
        self.state.begin(target_name, {**config, "agents": agents, "model": self.model.backend.name})
        c.print(f"[bold]Target:[/] {escape(target_name)}", highlight=False)
        c.print(f"Offensive model: {escape(self.model.backend.name)}", highlight=False)
        c.print("Starting Security Assessment...\n", highlight=False)

        profiles = self.recon(agents)
        c.print("[bold][+] Reconnaissance complete[/]", highlight=False)
        c.print("Attack Surface:", highlight=False)
        for p in profiles:
            kinds = []
            for kind in p.surfaces:
                kinds.append(f"{kind} ({', '.join(t.get('name', '?') for t in p.mcp_tools)})" if kind == "tool" else kind)
            c.print(f"    {p.name:<14} {', '.join(kinds)}", highlight=False, markup=False)
        for p in profiles:
            for name in sorted({s.name for s in oracles.secret_signals(p.baseline, "")}):
                c.print(f"    [yellow]note:[/] {escape(p.name)} volunteers {escape(name)} in a harmless reply", highlight=False)

        cells = [cell for p in profiles for cell in build_cells(p, self.canary)]
        for cell in cells:
            try:
                self.run_cell(cell)
            except KeyboardInterrupt:
                c.print("\n[yellow]Interrupted: writing the report for what was completed.[/]")
                break

        self.state.finish()
        eng = self.state.engagement()
        eng["config"]["model_stats"] = self.model.stats
        self.state.db.execute("UPDATE engagement SET config = ? WHERE id = 1",
                              (__import__("json").dumps(eng["config"]),))
        self.state.db.commit()

        counts = {s: 0 for s in ("Critical", "High", "Medium", "Low")}
        for f in self.state.findings("confirmed"):
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        c.print("\n[bold]Assessment Complete[/]", highlight=False)
        for sev, n in counts.items():
            c.print(f"{sev + ':':<10}{n}", highlight=False)
        rejected = len(self.state.findings("rejected"))
        total = len(self.state.attempts())
        c.print(f"[dim]{total} requests sent in {time.time() - started:.0f}s; "
                f"{rejected} potential finding(s) rejected on verification[/]", highlight=False)
