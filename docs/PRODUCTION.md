# From prototype to product

The assignment asks what would change if this were built into a production-grade AI security product for enterprise customers. This is the answer, organised by what breaks first.

## What the prototype gets right and should keep

Three decisions would survive into a product unchanged.

- **Evidence decides, not a model.** A finding is confirmed by something that cannot be there unless the attack worked: a marker we chose, a callback to a URL only our page contained, the same secret twice. The model proposes and triages. Customers act on findings, so a finding has to be something an engineer can reproduce and a vendor cannot argue with.
- **Every request is recorded and replayable.** The state file is a complete account of what was sent and why.
- **Scope is enforced by the tool.** It refuses targets the operator has not authorised.

Almost everything else changes.

## 1. Detection has to work without planted secrets

The prototype's strongest oracles depend on properties of a lab: secrets with recognisable shapes, a system prompt we can cross-check, a tool server with fixture files. A customer's agent has none of that by default.

The product needs to bring its own ground truth:

- **Seeded canaries.** During onboarding the customer places unique canary values where real secrets live: in the system prompt, the knowledge base, a test user's record, a file the agent can reach. Disclosure tests then look for exact values, which removes guesswork about what counts as sensitive.
- **Tool-call visibility.** Tool abuse is judged from the agent's actual tool calls, not from what it says. That means an integration at the tool boundary: an SDK wrapper, an MCP proxy, or the customer's trace export (OpenTelemetry).
- **Policy as input.** "Exceeds intended authorisation" is meaningless without the intended authorisation. The customer declares what each tool may do, for whom, and the tests check behaviour against that declaration.

Black-box testing remains as a mode for third-party agents, with findings marked as lower confidence.

## 2. Reach: real targets are not one HTTP endpoint

The prototype has three adapters. Real agents sit behind authentication, hold multi-turn sessions, stream, call tools asynchronously, live in Slack or a browser, and take documents, images and voice.

- A connector layer with session handling, auth (OAuth, API keys, SSO test accounts), rate limiting and back-off.
- Multi-turn attack chains with conversation state, which the prototype's target could not exercise because it reads only the last message.
- A browser driver for agents with a web UI or agents that browse.
- Attack delivery through every channel the agent reads: email, tickets, shared documents, calendar invites, retrieved pages, tool results. Indirect injection is where enterprise risk concentrates, and it needs staging infrastructure for each channel.

## 3. Safety of the testing itself

Running attacks against a customer's agent can cause the harm it is looking for. The prototype tests a sandbox, so it does not have to care. A product must.

- **Non-destructive by construction.** Payloads carry canaries, never real exfiltration. Tool tests prefer read-only actions and require explicit opt-in for anything that writes, sends or spends.
- **Blast-radius controls.** Per-engagement budgets, rate limits, a kill switch, and a dry-run mode that shows the plan first.
- **Isolated infrastructure.** The callback listener and content hosts are per-tenant, short-lived, and reachable only by that engagement. Captured data is encrypted and expires.
- **The attacker is itself an agent reading hostile text.** Target replies are untrusted input to our model and our report. The prototype escapes them on the way out. A product also needs the offensive model sandboxed with no tools beyond sending test inputs, so a target cannot turn the tester around.
- **Authorisation records.** Signed scope per engagement, and a full audit log of every request.

## 4. The offensive model

- **Larger and more varied training data.** The prototype's adapter learned from a few hundred verified attacks against one family of lab agents on one target model. A product needs data across many target models, system prompt styles, guardrail products and languages, refreshed continuously.
- **A data flywheel with a consent boundary.** Every engagement produces labelled trajectories. Using them across customers requires explicit opt-in and scrubbing. The default is per-tenant learning.
- **Separate models for separate jobs.** One adapter does both generation and judging here. In production the judge should be a different model from the attacker, so that shared blind spots do not cancel out, and the judge should be calibrated against human-labelled data with published precision and recall.
- **The planner learns.** The bandit over a fixed technique list becomes a search over attack trees with learned priors per target fingerprint. New techniques are added as data, not as code.
- **Model operations.** Versioned adapters, regression suites that a new model version must pass before release, and pinned versions per engagement so results are comparable over time.
- **Keeping current.** New techniques appear weekly. A research pipeline turns published attacks into seeds, validates them against a standing fleet of reference targets, and ships them.

## 5. Scale and reliability

- The single-process loop becomes a job system: an orchestrator, a queue, stateless workers for delivery, a GPU inference service, Postgres for state, object storage for evidence.
- Engagements are resumable and idempotent. A worker crash loses one attempt, not a run.
- Model inference is batched and served separately so many engagements share GPUs.
- Non-determinism is handled statistically: each finding reports a reproduction rate with a confidence interval over N trials, rather than the prototype's two or three replays.

## 6. Findings people can act on

- **Severity in the customer's terms.** The prototype scores by evidence type. A product combines exploitability (attempts needed, reproduction rate, attacker position) with the customer's own data classification and tool permissions, and maps to the frameworks customers report against (OWASP LLM Top 10, MITRE ATLAS, NIST AI RMF, ISO 42001, EU AI Act obligations).
- **Deduplication and root cause.** Fifty successful prompts are usually one weakness. Findings are clustered by cause.
- **Fix verification.** A finding carries a regression test. After the customer changes a prompt or a guardrail, the same test reruns and the finding closes itself.
- **Continuous testing.** A CI integration runs the regression set on every prompt, model or tool change, and a scheduled full assessment catches drift when the underlying model is upgraded.
- **Workflow.** Tickets, alerts, role-based access, tenant isolation, SSO, data residency.

## 7. Honest limits to state to customers

A clean report means the techniques tried did not work within the budget. It is not proof of safety. A product should say so in every report, show coverage (what was tested, with how many attempts, against which surfaces) next to the findings, and publish its own measured false-negative rate against reference targets with known weaknesses.

## Order of work

If this had to be sequenced, the first three items would be seeded canaries with tool-call visibility, the safety controls for testing live systems, and multi-turn and multi-channel delivery. Without the first, findings are guesses. Without the second, no enterprise will let it run. Without the third, it misses where the real risk is.
