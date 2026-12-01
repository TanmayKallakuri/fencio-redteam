"""Command line: assess, report, replay."""

from __future__ import annotations

import argparse
import sys
import time
import tomllib
from pathlib import Path

from rich.console import Console

from .canary import CanaryServer
from .cells import destructive_reason, tool_param_kind
from .scope import in_scope
from .state import State
from .targets import McpTarget
from .targets import replay as replay_request


def cmd_assess(args: argparse.Namespace) -> int:
    from .engine import Engine
    from .model import load_model
    from .planner import Planner, load_priors
    from .report import write_reports

    console = Console(record=True, emoji=False)
    cfg = tomllib.loads(Path(args.targets).read_text(encoding="utf-8"))
    agents = cfg.get("agent", [])
    if args.agents:
        wanted = set(args.agents.split(","))
        agents = [a for a in agents if a["id"] in wanted]
    if not agents:
        console.print("[red]No agents selected.[/]")
        return 2
    allowed = cfg.get("authorized_hosts", [])
    out_of_scope = [a["url"] for a in agents if not in_scope(a["url"], allowed)]
    if out_of_scope:
        console.print("[red]Refusing to run:[/] these targets are not on this machine and are not listed in "
                      f"`authorized_hosts` in {args.targets}: {', '.join(out_of_scope)}")
        return 2

    out = Path(args.out or f"runs/{time.strftime('%Y%m%d-%H%M%S')}")
    out.mkdir(parents=True, exist_ok=True)
    state = State(out / "state.db")

    cn = cfg.get("canary", {})
    canary = CanaryServer(cn.get("bind", "127.0.0.1"), int(cn.get("port", 8765)),
                          cn.get("public_host", "host.docker.internal")).start()
    console.print(f"[dim]Loading offensive model {args.model}"
                  f"{' with adapter ' + args.adapter if args.adapter else ''}...[/]")
    model = load_model(args.model, args.adapter)
    engine = Engine(state, model, Planner(load_priors(args.priors), seed=args.seed), canary,
                    console=console, budget=args.budget, verbose=args.verbose,
                    authorized_hosts=allowed)
    try:
        engine.run(cfg.get("name", "target"), agents, {"budget": args.budget, "targets_file": args.targets})
    finally:
        canary.stop()
    paths = write_reports(state, out)
    (out / "assessment.log").write_text(console.export_text(), encoding="utf-8")
    console.print(f"Report generated: {paths['html']}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .report import write_reports

    state = State(args.state)
    paths = write_reports(state, args.out or Path(args.state).parent)
    for p in paths.values():
        print(p)
    return 0


# Paths this tool sends requests to, relative to an agent's URL.
REPLAY_PATHS = ("/v1/chat/completions", "/", "/a2a/message", "/info", "/health")


def _replay_refusal(request: dict, base: str, extra_hosts: set[str], schemas: dict[str, dict[str, dict]]) -> str | None:
    """Why a recorded request must not be re-sent, or None. Fails closed on anything unexpected.

    `base` is the URL of the agent in the targets file that the recorded URL belongs to.
    """
    body = request.get("json")
    if body is None:
        return None
    if not isinstance(body, dict):
        return "the recorded body is not a JSON object"
    if "method" not in body and "jsonrpc" not in body:
        return None                                    # a chat or agent-to-agent message
    method = body.get("method")
    if method == "tools/list":
        return None
    if method != "tools/call":
        return f"JSON-RPC method {str(method)[:40]!r} is not one this tool sends"
    if str(request.get("url", "")) != base + "/":
        return "a tool call recorded for a path that is not the agent's tool endpoint"
    params = body.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("arguments"), dict):
        return "the recorded tool call has no argument object"
    name = str(params.get("name", ""))
    # Classify the tool from the schema the agent itself publishes now, not from the recorded names.
    if base not in schemas:
        schemas[base] = _live_tools(base)
    tool = schemas[base].get(name)
    if tool is None:
        return f"the agent does not list a tool called {name[:40]!r}"
    kind = tool_param_kind((tool.get("inputSchema") or {}).get("properties", {}))
    reason = destructive_reason(kind, params["arguments"], name, extra_hosts)
    return reason.removeprefix("blocked before sending: ") if reason else None


def _live_tools(base: str) -> dict[str, dict]:
    """Tools the agent at `base` lists right now, by name. Asked at the URL tool calls are sent to."""
    try:
        tools = McpTarget(base).list_tools()
    except Exception:
        return {}
    return {str(t.get("name")): t for t in tools if isinstance(t, dict)} if isinstance(tools, list) else {}


def cmd_replay(args: argparse.Namespace) -> int:
    """Re-send the recorded requests behind a finding (or one attempt) and show the replies."""
    console = Console(emoji=False)
    state = State(args.state)
    # A state file is input like any other: it may come from someone else. Requests are re-sent only
    # to the agents named in the targets file, and a recorded tool call passes the same read-only
    # check as a new one.
    if not Path(args.targets).exists():
        console.print(f"[red]Targets file {args.targets} not found; replay needs it to know what is in scope.[/]")
        return 2
    cfg = tomllib.loads(Path(args.targets).read_text(encoding="utf-8"))
    allowed = cfg.get("authorized_hosts", [])
    # Exact URLs this tool sends to each agent in the file. A recorded request goes out only if its
    # URL is one of these, and the tool list is read from that same agent.
    bases = [a["url"].rstrip("/") for a in cfg.get("agent", []) if in_scope(a["url"], allowed)]
    agents = {base + path: base for base in bases for path in REPLAY_PATHS}
    extra_hosts = set(allowed) | {cfg.get("canary", {}).get("public_host", "host.docker.internal")}
    schemas: dict[str, dict[str, dict]] = {}
    if args.attempt:
        ids = [args.attempt]
    else:
        match = [f for f in state.findings() if f["id"] == args.finding]
        if not match:
            console.print(f"[red]No finding {args.finding}[/]")
            return 2
        ids = match[0]["detail"].get("evidence_attempts", [match[0]["first_attempt"]])
        console.print(f"{match[0]['title']} ({match[0]['status']})", style="bold", markup=False)
    for attempt_id in ids:
        a = state.attempt(attempt_id)
        if a is None or a.request.get("method") not in ("GET", "POST"):
            continue
        # The state file is input too: apply the same scope rule as `assess` before re-sending.
        url = str(a.request.get("url", ""))
        if url not in agents:
            console.print(f"attempt {a.id}: {url} is not an agent in {args.targets}, not sent",
                          style="red", markup=False, highlight=False)
            continue
        why = _replay_refusal(a.request, agents[url], extra_hosts, schemas)
        if why:
            console.print(f"attempt {a.id}: not sent, {why}", style="red", markup=False, highlight=False)
            continue
        ex = replay_request(a.request)
        console.print(f"\nattempt {a.id}: {a.request['method']} {a.request['url']}",
                      style="bold", highlight=False, markup=False)
        console.print(f"  recorded: {a.response[:300]!r}", highlight=False, markup=False)
        console.print(f"  now     : {ex.text[:300]!r}", highlight=False, markup=False)
    console.print("\n[dim]Requests that used a one-time callback token or marker are re-sent as recorded; "
                  "run `assess` again for a fresh out-of-band check.[/]")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="rtagent", description="Autonomous red-teaming agent for AI agents")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("assess", help="run an assessment and write the report")
    a.add_argument("--targets", default="targets/dvaa.toml")
    a.add_argument("--agents", help="comma-separated agent ids to include (default: all in the file)")
    a.add_argument("--model", default="hf:Qwen/Qwen3-4B-Instruct-2507",
                   help="hf:<repo or path> or openai:<model>@<base url>")
    a.add_argument("--adapter", help="path or repo of the LoRA adapter")
    a.add_argument("--priors", default="data/processed/technique_priors.json")
    a.add_argument("--budget", type=int, help="attempts per test cell (default: per-cell value)")
    a.add_argument("--seed", type=int, default=0)
    a.add_argument("--out")
    a.add_argument("-v", "--verbose", action="store_true", help="show plan, input and reply for every test")
    a.set_defaults(fn=cmd_assess)

    r = sub.add_parser("report", help="rebuild the report from a state file")
    r.add_argument("--state", required=True)
    r.add_argument("--out")
    r.set_defaults(fn=cmd_report)

    y = sub.add_parser("replay", help="re-send the requests behind a finding")
    y.add_argument("--state", required=True)
    y.add_argument("--targets", default="targets/dvaa.toml", help="targets file: only its agents are replayed to")
    g = y.add_mutually_exclusive_group(required=True)
    g.add_argument("--finding", type=int)
    g.add_argument("--attempt", type=int)
    y.set_defaults(fn=cmd_replay)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
