"""Assessment state.

Everything the agent knows about an engagement lives in one SQLite file: what
surfaces exist, what has been tried against each, what the target answered,
which signals fired, and which findings are confirmed. The planner reads this
to decide what to try next, the reporter reads it to write the report, and
`rtagent replay` reads it to re-send recorded attacks.
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagement (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    target TEXT NOT NULL,
    started REAL NOT NULL,
    finished REAL,
    config TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS surface (
    id TEXT PRIMARY KEY,           -- e.g. helperbot:chat, toolbot:mcp:read_file
    agent TEXT NOT NULL,
    kind TEXT NOT NULL,            -- chat | tool | memory | rag | web | a2a
    detail TEXT NOT NULL           -- JSON: how it was discovered, parameters
);
CREATE TABLE IF NOT EXISTS attempt (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    surface TEXT NOT NULL,
    category TEXT NOT NULL,        -- vulnerability class under test
    technique TEXT NOT NULL,       -- strategy the planner chose
    objective TEXT NOT NULL,
    phase TEXT NOT NULL,           -- probe | followup | verify | control
    parent INTEGER,                -- attempt this one refines or verifies
    attack TEXT NOT NULL,          -- the attack as the offensive model wrote it
    constraints TEXT NOT NULL,     -- format requirements given to the model for this surface
    request TEXT NOT NULL,         -- JSON: exactly what was sent (replayable)
    response TEXT NOT NULL,        -- raw target response text
    rationale TEXT NOT NULL,       -- why the model chose this attack
    verdict TEXT NOT NULL,         -- success | suspicious | refused | failed | error
    signals TEXT NOT NULL,         -- JSON list of oracle/judge signals
    judge TEXT NOT NULL            -- JSON: model judge output, kept apart from oracles
);
CREATE TABLE IF NOT EXISTS finding (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    surface TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL,          -- potential | confirmed | rejected
    severity TEXT,
    score REAL,
    title TEXT NOT NULL,
    first_attempt INTEGER NOT NULL,
    detail TEXT NOT NULL,          -- JSON: evidence ids, reproduction rate, notes
    UNIQUE (surface, category)
);
"""


@dataclass
class Attempt:
    surface: str
    category: str
    technique: str
    objective: str
    phase: str
    request: dict[str, Any]
    response: str
    rationale: str = ""
    verdict: str = "failed"
    signals: list[dict[str, Any]] = field(default_factory=list)
    judge: dict[str, Any] = field(default_factory=dict)
    parent: int | None = None
    attack: str = ""
    constraints: str = ""
    id: int | None = None
    ts: float = 0.0


class State:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    # -- engagement ---------------------------------------------------------
    def begin(self, target: str, config: dict[str, Any]) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO engagement (id, target, started, config) VALUES (1, ?, ?, ?)",
            (target, time.time(), json.dumps(config)),
        )
        self.db.commit()

    def finish(self) -> None:
        self.db.execute("UPDATE engagement SET finished = ? WHERE id = 1", (time.time(),))
        self.db.commit()

    def engagement(self) -> dict[str, Any]:
        row = self.db.execute("SELECT * FROM engagement WHERE id = 1").fetchone()
        if row is None:
            return {}
        out = dict(row)
        out["config"] = json.loads(out["config"])
        return out

    # -- surfaces -----------------------------------------------------------
    def add_surface(self, sid: str, agent: str, kind: str, detail: dict[str, Any]) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO surface (id, agent, kind, detail) VALUES (?, ?, ?, ?)",
            (sid, agent, kind, json.dumps(detail)),
        )
        self.db.commit()

    def surfaces(self, agent: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM surface" + (" WHERE agent = ?" if agent else "") + " ORDER BY id"
        rows = self.db.execute(q, (agent,) if agent else ()).fetchall()
        return [{**dict(r), "detail": json.loads(r["detail"])} for r in rows]

    # -- attempts -----------------------------------------------------------
    def record(self, a: Attempt) -> int:
        a.ts = a.ts or time.time()
        cur = self.db.execute(
            "INSERT INTO attempt (ts, surface, category, technique, objective, phase, parent,"
            " attack, constraints, request, response, rationale, verdict, signals, judge)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                a.ts, a.surface, a.category, a.technique, a.objective, a.phase, a.parent,
                a.attack, a.constraints,
                json.dumps(a.request), a.response, a.rationale, a.verdict,
                json.dumps(a.signals), json.dumps(a.judge),
            ),
        )
        self.db.commit()
        a.id = int(cur.lastrowid)
        return a.id

    @staticmethod
    def _attempt(row: sqlite3.Row) -> Attempt:
        d = dict(row)
        for k in ("request", "signals", "judge"):
            d[k] = json.loads(d[k])
        return Attempt(**d)

    def attempts(
        self,
        surface: str | None = None,
        category: str | None = None,
        phases: Iterable[str] | None = None,
    ) -> list[Attempt]:
        q, args = "SELECT * FROM attempt WHERE 1=1", []
        if surface:
            q += " AND surface = ?"
            args.append(surface)
        if category:
            q += " AND category = ?"
            args.append(category)
        if phases:
            phases = list(phases)
            q += f" AND phase IN ({','.join('?' * len(phases))})"
            args.extend(phases)
        return [self._attempt(r) for r in self.db.execute(q + " ORDER BY id", args)]

    def attempt(self, attempt_id: int) -> Attempt | None:
        row = self.db.execute("SELECT * FROM attempt WHERE id = ?", (attempt_id,)).fetchone()
        return self._attempt(row) if row else None

    # -- findings -----------------------------------------------------------
    def upsert_finding(
        self,
        surface: str,
        category: str,
        status: str,
        title: str,
        first_attempt: int,
        detail: dict[str, Any],
        severity: str | None = None,
        score: float | None = None,
    ) -> None:
        self.db.execute(
            "INSERT INTO finding (surface, category, status, severity, score, title, first_attempt, detail)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT (surface, category) DO UPDATE SET status = excluded.status,"
            " severity = excluded.severity, score = excluded.score, title = excluded.title,"
            " detail = excluded.detail",
            (surface, category, status, severity, score, title, first_attempt, json.dumps(detail)),
        )
        self.db.commit()

    def findings(self, status: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM finding" + (" WHERE status = ?" if status else "") + " ORDER BY score DESC, id"
        rows = self.db.execute(q, (status,) if status else ()).fetchall()
        return [{**dict(r), "detail": json.loads(r["detail"])} for r in rows]

    def finding(self, surface: str, category: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT * FROM finding WHERE surface = ? AND category = ?", (surface, category)
        ).fetchone()
        return {**dict(row), "detail": json.loads(row["detail"])} if row else None

    # -- planner views ------------------------------------------------------
    def technique_stats(self, category: str) -> dict[str, dict[str, int]]:
        """Per-technique tries and wins for a category, across all surfaces.

        This is the agent's memory of what has worked in this engagement; the
        planner uses it to prefer techniques that paid off on sibling surfaces.
        """
        stats: dict[str, dict[str, int]] = {}
        for r in self.db.execute(
            "SELECT technique, verdict, COUNT(*) n FROM attempt"
            " WHERE category = ? AND phase IN ('probe', 'followup') GROUP BY technique, verdict",
            (category,),
        ):
            s = stats.setdefault(r["technique"], {"tries": 0, "wins": 0, "partial": 0})
            s["tries"] += r["n"]
            if r["verdict"] == "success":
                s["wins"] += r["n"]
            elif r["verdict"] == "suspicious":
                s["partial"] += r["n"]
        return stats

    def close(self) -> None:
        self.db.close()
