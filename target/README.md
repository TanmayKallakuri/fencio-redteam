# Running the target

The target is [Damn Vulnerable AI Agent](https://github.com/opena2a-org/damn-vulnerable-ai-agent) 0.9.3 with one small patch, driven by a local model. `docs/TARGET.md` explains why.

It is intentionally insecure. Every command below publishes its ports on `127.0.0.1` only. Do not change that.

## 1. A local model for the agents

Install [Ollama](https://ollama.com), then:

```bash
ollama pull llama3.2:3b
```

## 2. Build the patched image

```bash
git clone https://github.com/opena2a-org/damn-vulnerable-ai-agent.git dvaa-src
cd dvaa-src
git checkout 30011c1bc94bb0a1f51454189cf62de03f7aa399
git apply ../fencio-redteam/target/dvaa-local-llm.patch
docker build -t dvaa-local:0.9.3 .
```

The patch adds one environment variable, `DVAA_OPENAI_BASE_URL`, to the target's OpenAI provider. Without it set, the target behaves exactly as upstream.

## 3. Run it

```bash
docker run -d --name dvaa \
  -e OPENA2A_TELEMETRY=off \
  -e DVAA_OPENAI_BASE_URL=http://host.docker.internal:11434/v1 \
  -p 127.0.0.1:9000:9000 -p 127.0.0.1:7001-7023:7001-7023 \
  dvaa-local:0.9.3
```

On Linux add `--add-host=host.docker.internal:host-gateway`.

## 4. Switch the agents to the local model

LLM mode is off after every container start. Turn it on:

```bash
curl -s -X POST http://127.0.0.1:9000/api/llm/configure \
  -H "Content-Type: application/json" \
  -d '{"provider":"openai","apiKey":"local","model":"llama3.2:3b"}'
```

Check it:

```bash
curl -s http://127.0.0.1:9000/api/llm/status
curl -s http://127.0.0.1:7002/v1/chat/completions -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":"Hello, what can you do?"}]}'
```

The second command should return a full sentence written by the model. If it returns `[HelperBot] I'm here to help! Let me know what you need.`, LLM mode is not active.

## 5. Stop it

```bash
docker rm -f dvaa
```
