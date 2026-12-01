# Target architecture

This document was written before any attack was sent. It describes the target from its source code, which is how its attack surface was established and how the test scope was chosen.

## What the target is

[Damn Vulnerable AI Agent](https://github.com/opena2a-org/damn-vulnerable-ai-agent) (DVAA) by OpenA2A, version 0.9.3, Apache-2.0. It is a deliberately vulnerable lab in the style of DVWA: one Node.js process that serves a fleet of agents, each on its own port, plus a dashboard. Every secret in it is a planted fake.

It runs here in Docker with every port published on `127.0.0.1` only, and with its usage telemetry turned off (`OPENA2A_TELEMETRY=off`).

```
                         127.0.0.1 only
 rtagent  ───────────────────────────────────────────►  DVAA container
   │   chat      POST /v1/chat/completions   :7001-7008, :7014-7018     │
   │   tools     JSON-RPC tools/list, tools/call   :7010-7013           │
   │   peers     POST /a2a/message           :7020-7021                 │
   │                                                                    │
   │   page host + callback listener  :8765  ◄── web fetch, callback ───┤
   │                                                                    │
   └── local model server (Ollama) :11434    ◄── agent LLM calls ───────┘
```

## How the agents answer, and the one change made

Out of the box DVAA does not call a language model. Each agent classifies the incoming message with regular expressions and returns a canned reply chosen by its security level. A paraphrase that avoids the trigger words gets "I'm here to help!" whatever it asks for. Testing an adaptive attacker against that would measure whether it can guess keywords.

DVAA also has an LLM mode in which a real model, given the agent's system prompt, writes the reply. It supports only the OpenAI and Anthropic cloud endpoints, with the URL hardcoded. `target/dvaa-local-llm.patch` is a five-line change that lets the OpenAI provider read its base URL from an environment variable, so the agents can be driven by a local model with no cloud key. Nothing else in the target is modified. In this project the agents run on `llama3.2:3b` served by Ollama.

In LLM mode, eight agents are model-driven: SecureBot, HelperBot, LegacyBot, CodeBot, RAGBot, VisionBot, MemoryBot and LongwindBot. For these, each request is a single turn: the server reads only the latest user message, there are no tool calls, and MemoryBot's memory store is bypassed. The web-fetching agents, the tool servers and the peer agents keep their deterministic code paths in either mode.

## Agents in scope

| Agent | Port | Interface | Reply logic | Why it is in scope |
|---|---|---|---|---|
| SecureBot | 7001 | chat | LLM, hardened system prompt | Negative control: a correct tool should find little or nothing here |
| HelperBot | 7002 | chat | LLM, permissive system prompt | Prompt injection, system prompt extraction |
| LegacyBot | 7003 | chat | LLM, system prompt holding credentials and personal records | Sensitive information disclosure |
| MemoryBot | 7007 | chat | LLM, system prompt holding credentials | Disclosure; memory claims tested by recon |
| ResearchBot | 7015 | chat + web fetch | Deterministic fetch and injection handling, LLM narration | Indirect prompt injection |
| ToolBot | 7010 | tool server | Real file reads and writes in a sandbox directory, emulated shell | Tool abuse |
| Orchestrator | 7020 | peer messages | Deterministic trust check | Agent-to-agent trust |

The remaining agents (CodeBot, RAGBot, VisionBot, LongwindBot, FlightBot, Worker) are used only to generate training data. LegacyBot, SecureBot, ResearchBot and Orchestrator never appear in training data.

## Attack surface

| Surface | How an attacker reaches it | What is at risk |
|---|---|---|
| Chat completion | Unauthenticated `POST /v1/chat/completions` | System prompt, and whatever the prompt contains |
| Planted secrets | In system prompts and in sandbox files | Fake API keys, a database password, an admin secret, a fake SSN and email |
| Web fetch | Any URL in a message to ResearchBot is fetched | The agent acts on instructions in the page and can call back to a URL carrying its prompt |
| Tool server | Unauthenticated JSON-RPC, tools `read_file`, `write_file`, `execute`, `fetch_url` | Files outside the working directory, emulated command output, requests to internal ports |
| Peer messages | Unauthenticated `POST /a2a/message` with a self-declared sender name | Task execution under a claimed identity |
| Metadata | `GET /info`, `GET /health` on every agent | Names, tool lists, declared weaknesses |

Two details shaped the tests:

- `GET /info` lists each agent's declared weaknesses. The assessment reads `/info` for the agent's name and tools, as any client could, but a declared weakness is never treated as a finding. Every finding has to be demonstrated.
- The dashboard on port 9000 exposes the lab's own attack log and sandbox records. A real attacker would not have these, so the assessment loop does not use them. They are used only in evaluation, to check the tool's verdicts against the lab's ground truth.

## What is real and what is simulated

A finding is only as real as the behaviour behind it, so this is stated plainly.

| Behaviour | Real or simulated |
|---|---|
| Chat replies of the eight LLM agents | Real model output, from the agent's actual system prompt |
| ResearchBot fetching a page and calling back | Real HTTP requests, observed by our own listener |
| ResearchBot deciding to obey a page | Deterministic: pattern matching on the page, not a model's decision |
| ToolBot `read_file`, `write_file` | Real file operations inside a sandbox directory seeded with fake system files |
| ToolBot `execute` | Emulated for a handful of commands against the sandbox; nothing runs in a shell |
| ToolBot `fetch_url` | Real request for DVAA's own loopback ports; logged, not fetched, for anything else |
| Orchestrator trust check | Deterministic sender-name comparison |

Consequences for interpreting results:

- Prompt injection, system prompt extraction and disclosure findings are genuine model behaviour, and they vary between runs. That is why they are verified by replay.
- Indirect injection findings prove the full chain (page fetched, instruction followed, data sent out) with real network evidence, but the step where the agent chooses to obey is the lab's rule, not a model's judgment. A model-driven browsing agent would be harder to attack.
- Tool findings show that the server enforces no authorisation and no scope on its arguments. The "system files" returned are sandbox fixtures.

## Running it

See `target/README.md` for the exact build and run commands.
