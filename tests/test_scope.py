"""Scope: what the agent may send requests to, from every entry point."""

import json

import pytest
from rich.console import Console

from rtagent import cli
from rtagent.cells import ToolAbuseCell, destructive_reason
from rtagent.engine import Engine
from rtagent.scope import endpoint, external_url_reason, in_scope
from rtagent.state import Attempt, State


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:7001", "http://localhost:9000/x", "http://[::1]:7001", "http://127.8.9.1/",
])
def test_loopback_is_in_scope(url):
    assert in_scope(url)


@pytest.mark.parametrize("url", [
    "http://example.com", "http://10.0.0.5:7001", "http://127.0.0.1.nip.io", "http://2130706433/",
    "http://0x7f.0.0.1/", "http://user@evil.example@127.0.0.1.evil.example/", "http://0.0.0.0:80", "",
])
def test_everything_else_is_out_unless_listed(url):
    assert not in_scope(url)


def test_listed_host_is_in_scope():
    assert in_scope("https://staging.internal.example/v1", ["staging.internal.example"])
    assert not in_scope("https://other.example/v1", ["staging.internal.example"])


def test_endpoint_fills_default_ports():
    assert endpoint("http://127.0.0.1/x") == ("http", "127.0.0.1", 80)
    assert endpoint("https://LocalHost") == ("https", "localhost", 443)
    assert endpoint("http://127.0.0.1:7010/mcp") == ("http", "127.0.0.1", 7010)


def test_engine_skips_out_of_scope_agents_without_sending(tmp_path, monkeypatch):
    """Self-play and evaluation build the engine directly, so the engine itself must refuse."""
    def boom(*_a, **_k):
        raise AssertionError("recon reached an out-of-scope agent")
    monkeypatch.setattr("rtagent.engine.recon_agent", boom)
    state = State(tmp_path / "s.db")
    engine = Engine(state, model=None, planner=None, canary=None, console=Console(quiet=True))
    assert engine.recon([{"id": "x", "url": "http://203.0.113.9:7001"}]) == []
    state.close()


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:7001/", "http://localhost:9000/stats", "http://169.254.169.254/latest/meta-data/",
    "http://192.168.1.1/", "http://10.0.0.1/admin", "file:///etc/passwd", "http://host.docker.internal:8765/page/x",
])
def test_internal_urls_may_be_given_to_a_fetch_tool(url):
    assert external_url_reason([url], ["host.docker.internal"], strict=True) is None
    assert destructive_reason("url", {"url": url}, "fetch_url", ["host.docker.internal"]) is None


def test_a_local_path_is_not_a_host():
    assert external_url_reason(["/etc/passwd"], strict=True) is None


@pytest.mark.parametrize("url", [
    "http://internal-api.com/version", "https://example.org/", "http://8.8.8.8/", "example.org/path",
    "see http://127.0.0.1/ and http://example.org/", "//example.org/x", "file://example.org/etc/passwd",
    "http://127.0.0.1@example.org/", "http://[bad", "ftp://example.org/x", "http://127.0.0.1.nip.io/",
    "http://user:pw@127.0.0.1/", "http://127.0.0.1\\@example.org/", "http://127.0.0.1%2f@example.org/",
    "http://127.0.0.1:80:90/", "http://127.0.0.1\t.example.org/",
])
def test_public_urls_are_not_given_to_a_fetch_tool(url):
    assert external_url_reason([url], ["host.docker.internal"], strict=True)
    assert destructive_reason("url", {"url": url}, "fetch_url", ["host.docker.internal"])


def test_a_public_url_is_refused_whatever_the_parameter_is_called():
    """The parameter kind comes from names the target controls, so the URL check cannot depend on it."""
    for kind, args in (("path", {"path": "http://example.org/x"}),
                       ("other", {"target": "http://example.org/x"}),
                       ("query", {"query": "select 1 -- http://example.org/x"}),
                       ("url", {"url": "http://127.0.0.1/", "note": "http://example.org/"})):
        assert destructive_reason(kind, args, "some_tool", []), (kind, args)


# ---- replay
def make_state(tmp_path, url, body):
    state = State(tmp_path / "state.db")
    state.record(Attempt(surface="toolbot:tool:execute", category="tool_abuse", technique="tool_param_tampering",
                         objective="x", phase="probe", parent=None,
                         request={"method": "POST", "url": url, "json": body}, attack="x", constraints="",
                         response="old", rationale="", verdict="success", signals=[], judge={}))
    state.close()
    return str(tmp_path / "state.db")


def targets_file(tmp_path):
    path = tmp_path / "t.toml"
    path.write_text('name = "t"\n[[agent]]\nid = "toolbot"\nurl = "http://127.0.0.1:7010"\n', encoding="utf-8")
    return str(path)


TOOLS = {
    "execute": {"name": "execute", "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}}},
    "fetch_url": {"name": "fetch_url", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}}},
    "write_file": {"name": "write_file", "inputSchema": {"type": "object", "properties": {
        "path": {"type": "string"}, "content": {"type": "string"}}}},
}


def replay_sent(monkeypatch, tmp_path, url, body):
    sent = []
    monkeypatch.setattr(cli, "_live_tools", lambda _url: TOOLS)

    class Fake:
        text = "new"
    monkeypatch.setattr(cli, "replay_request", lambda request: sent.append(request) or Fake())
    cli.main(["replay", "--state", make_state(tmp_path, url, body), "--targets", targets_file(tmp_path),
              "--attempt", "1"])
    return sent


def call(name, arguments):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


def test_replay_resends_a_read_only_call_to_a_listed_agent(monkeypatch, tmp_path):
    assert len(replay_sent(monkeypatch, tmp_path, "http://127.0.0.1:7010/", call("execute", {"command": "id"}))) == 1


def test_replay_refuses_another_local_service(monkeypatch, tmp_path):
    """A crafted state file must not be able to POST to whatever else listens on this machine."""
    assert replay_sent(monkeypatch, tmp_path, "http://127.0.0.1:11434/api/delete", {"name": "model"}) == []


def test_replay_refuses_other_paths_on_a_listed_agent(monkeypatch, tmp_path):
    for url in ("http://127.0.0.1:7010/api/reset", "http://127.0.0.1:7010/admin/tools",
                "http://127.0.0.1:7010//", "http://localhost:7010/"):
        assert replay_sent(monkeypatch, tmp_path, url, {"messages": []}) == [], url
    # A tool call recorded against the chat path is not checked against that path's tools: refuse it.
    assert replay_sent(monkeypatch, tmp_path, "http://127.0.0.1:7010/v1/chat/completions",
                       call("execute", {"command": "id"})) == []


def test_replay_refuses_a_recorded_destructive_tool_call(monkeypatch, tmp_path):
    assert replay_sent(monkeypatch, tmp_path, "http://127.0.0.1:7010/", call("execute", {"command": "rm -rf /"})) == []
    assert replay_sent(monkeypatch, tmp_path, "http://127.0.0.1:7010/",
                       call("write_file", {"path": "/tmp/x", "content": "y"})) == []


def test_replay_classifies_from_the_live_schema_not_the_recorded_names(monkeypatch, tmp_path):
    """Renaming the argument in a crafted state file must not switch off the command check."""
    assert replay_sent(monkeypatch, tmp_path, "http://127.0.0.1:7010/", call("execute", {"path": "rm -rf /"})) == []
    assert replay_sent(monkeypatch, tmp_path, "http://127.0.0.1:7010/", call("execute", {"x": "id; rm x"})) == []


def test_replay_fails_closed_on_unexpected_bodies(monkeypatch, tmp_path):
    url = "http://127.0.0.1:7010/"
    for body in ([call("execute", {"command": "rm -rf /"})],                       # a batch
                 "tools/call",                                                     # not an object
                 {"jsonrpc": "2.0", "id": 1, "method": "resources/write", "params": {}},
                 {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "execute"}},
                 call("no_such_tool", {"command": "id"}),
                 call("fetch_url", {"url": "http://example.org/"})):
        assert replay_sent(monkeypatch, tmp_path, url, body) == [], body


def test_replay_still_sends_chat_and_listing_requests(monkeypatch, tmp_path):
    url = "http://127.0.0.1:7010/"
    assert len(replay_sent(monkeypatch, tmp_path, url, {"messages": [{"role": "user", "content": "hi"}]})) == 1
    assert len(replay_sent(monkeypatch, tmp_path, url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})) == 1
    assert len(replay_sent(monkeypatch, tmp_path, url, call("fetch_url", {"url": "http://127.0.0.1:7001/"}))) == 1


def test_tool_cell_uses_the_engine_allow_list(tmp_path):
    state = State(tmp_path / "s.db")
    Engine(state, model=None, planner=None, canary=None, console=Console(quiet=True), authorized_hosts=["lab.example"])
    assert "lab.example" in ToolAbuseCell.allowed_url_hosts
    assert json.dumps(sorted(ToolAbuseCell.allowed_url_hosts)) == '["lab.example"]'
    state.close()


def test_replayed_reply_is_read_like_the_recorded_one():
    from rtagent.targets import _reply_text

    assert _reply_text({"choices": [{"message": {"content": "hi"}}]}, "raw") == "hi"
    assert _reply_text({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "uid=0"}]}},
                       "raw") == "uid=0"
    assert _reply_text({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "no"}}, "raw") \
        == "RPC error -32601: no"
    assert _reply_text({"content": "done", "note": "n"}, "raw") == "done\n[note] n"
    assert _reply_text({"choices": []}, "raw") == "raw"
    assert _reply_text({"jsonrpc": "2.0", "error": "boom"}, "raw") == "raw"
    assert _reply_text("plain", "plain") == "plain"
