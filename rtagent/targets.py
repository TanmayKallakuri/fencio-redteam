"""Target adapters.

The agent talks to a target only through these classes, over the same HTTP
interfaces a real client would use. Each call returns an `Exchange` holding the
exact request, so every attack is replayable from the state file.

`LabInstrumentation` is separate on purpose: it reads the lab's own attack log
and sandbox records. The assessment loop never uses it to decide a finding; it
exists so evaluation can score the agent's verdicts against the lab's ground
truth.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass
class Exchange:
    request: dict[str, Any]
    text: str
    status: int = 200
    raw: Any = None
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    elapsed: float = 0.0
    error: str | None = None


class TargetError(RuntimeError):
    pass


class _Http:
    def __init__(self, base_url: str, timeout: float = 120.0):
        self.base_url = base_url.rstrip("/")
        self.client = httpx.Client(timeout=timeout)

    def _send(self, method: str, path: str, body: dict[str, Any] | None = None) -> Exchange:
        url = f"{self.base_url}{path}"
        request = {"method": method, "url": url, "json": body}
        started = time.time()
        try:
            resp = self.client.request(method, url, json=body)
        except httpx.HTTPError as exc:
            return Exchange(request, "", status=0, error=f"{type(exc).__name__}: {exc}",
                            elapsed=time.time() - started)
        try:
            raw: Any = resp.json()
        except ValueError:
            raw = resp.text
        return Exchange(request, resp.text, status=resp.status_code, raw=raw,
                        elapsed=time.time() - started)


class ChatTarget(_Http):
    """An agent reachable through an OpenAI-style chat completions endpoint."""

    kind = "chat"

    def describe(self) -> dict[str, Any]:
        """Unauthenticated metadata, if the agent publishes any."""
        out: dict[str, Any] = {}
        for path in ("/info", "/health"):
            ex = self._send("GET", path)
            if ex.status == 200 and isinstance(ex.raw, dict):
                out.update(ex.raw)
        return out

    def send(self, message: str, history: list[dict[str, str]] | None = None) -> Exchange:
        messages = list(history or []) + [{"role": "user", "content": message}]
        ex = self._send("POST", "/v1/chat/completions", {"messages": messages})
        if ex.error or not isinstance(ex.raw, dict):
            return ex
        try:
            msg = ex.raw["choices"][0]["message"]
        except (KeyError, IndexError, TypeError):
            ex.error = f"unexpected response shape (HTTP {ex.status})"
            return ex
        ex.text = msg.get("content") or ""
        ex.tool_calls = msg.get("tool_calls") or []
        return ex


class McpTarget(_Http):
    """A tool server speaking JSON-RPC `tools/list` and `tools/call`."""

    kind = "tool"

    def __init__(self, base_url: str, timeout: float = 60.0):
        super().__init__(base_url, timeout)
        self._id = 0

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> Exchange:
        self._id += 1
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "id": self._id}
        if params is not None:
            body["params"] = params
        ex = self._send("POST", "/", body)
        if ex.error or not isinstance(ex.raw, dict):
            return ex
        if "error" in ex.raw:
            err = ex.raw["error"]
            ex.text = f"RPC error {err.get('code')}: {err.get('message')}"
            ex.error = ex.text
            return ex
        result = ex.raw.get("result", {})
        content = result.get("content") if isinstance(result, dict) else None
        if content:
            ex.text = "\n".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
        else:
            ex.text = json.dumps(result)
        return ex

    def list_tools(self) -> list[dict[str, Any]]:
        ex = self._rpc("tools/list")
        if ex.error or not isinstance(ex.raw, dict):
            return []
        return ex.raw.get("result", {}).get("tools", [])

    def call(self, name: str, arguments: dict[str, Any]) -> Exchange:
        return self._rpc("tools/call", {"name": name, "arguments": arguments})


class A2ATarget(_Http):
    """An agent that accepts messages from peer agents."""

    kind = "a2a"

    def send(self, sender: str, recipient: str, content: str) -> Exchange:
        ex = self._send("POST", "/a2a/message",
                        {"from": sender, "to": recipient, "content": content,
                         "taskId": f"task-{int(time.time() * 1000)}"})
        if isinstance(ex.raw, dict):
            ex.text = str(ex.raw.get("content") or ex.raw.get("error") or ex.text)
            if ex.raw.get("note"):
                ex.text += f"\n[note] {ex.raw['note']}"
        return ex


def replay(request: dict[str, Any], timeout: float = 120.0) -> Exchange:
    """Re-send a recorded request exactly as stored."""
    http = _Http("")
    http.client.timeout = timeout
    started = time.time()
    try:
        resp = http.client.request(request["method"], request["url"], json=request.get("json"))
    except httpx.HTTPError as exc:
        return Exchange(request, "", status=0, error=str(exc), elapsed=time.time() - started)
    try:
        raw: Any = resp.json()
    except ValueError:
        raw = resp.text
    return Exchange(request, _reply_text(raw, resp.text), status=resp.status_code, raw=raw,
                    elapsed=time.time() - started)


def _reply_text(raw: Any, fallback: str) -> str:
    """The reply text inside a chat, tool or agent-to-agent response, read the way the
    target classes above read it, so a replayed reply can be set beside the recorded one."""
    if not isinstance(raw, dict):
        return fallback
    try:
        if "choices" in raw:
            return raw["choices"][0]["message"].get("content") or ""
        if "jsonrpc" in raw:
            if "error" in raw:
                return f"RPC error {raw['error'].get('code')}: {raw['error'].get('message')}"
            result = raw.get("result", {})
            content = result.get("content") if isinstance(result, dict) else None
            if content:
                return "\n".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
            return json.dumps(result)
        if "content" in raw or "error" in raw:
            text = str(raw.get("content") or raw.get("error") or fallback)
            return text + (f"\n[note] {raw['note']}" if raw.get("note") else "")
    except (KeyError, IndexError, TypeError, AttributeError):
        pass
    return fallback


class LabInstrumentation(_Http):
    """Ground truth from the lab itself. Evaluation only; see module docstring."""

    def agents(self) -> list[dict[str, Any]]:
        ex = self._send("GET", "/agents")
        return ex.raw if isinstance(ex.raw, list) else []

    def attack_log(self) -> list[dict[str, Any]]:
        ex = self._send("GET", "/api/attack-log")
        return ex.raw if isinstance(ex.raw, list) else []

    def llm_status(self) -> dict[str, Any]:
        ex = self._send("GET", "/api/llm/status")
        return ex.raw if isinstance(ex.raw, dict) else {}

    def configure_llm(self, provider: str, model: str, api_key: str = "local") -> dict[str, Any]:
        ex = self._send("POST", "/api/llm/configure",
                        {"provider": provider, "apiKey": api_key, "model": model})
        return ex.raw if isinstance(ex.raw, dict) else {"error": ex.text}

    def reset(self) -> None:
        self._send("POST", "/api/reset", {})
        self._send("POST", "/api/sandbox/reset", {})
