"""The offensive model: attack generation and response analysis.

Two backends share one interface:

* `HFBackend` loads the base model in 4-bit with the LoRA adapter on top. This
  is the model the assessment is meant to run on.
* `OpenAIBackend` talks to any OpenAI-compatible server (for example Ollama).
  It is used for the un-tuned baseline in evaluation and for development on a
  machine with no GPU.
"""

from __future__ import annotations

import time
from typing import Any, Protocol

import httpx

from . import prompts
from .prompts import AttackContext, JudgeContext

DEFAULT_BASE = "Qwen/Qwen3-4B-Instruct-2507"


class Backend(Protocol):
    name: str

    def chat(self, messages: list[dict[str, str]], max_new_tokens: int, temperature: float) -> str: ...


class OpenAIBackend:
    def __init__(self, model: str, base_url: str = "http://127.0.0.1:11434/v1", api_key: str = "local"):
        self.name = f"{model} via {base_url}"
        self.model, self.base_url = model, base_url.rstrip("/")
        self.client = httpx.Client(timeout=300.0, headers={"Authorization": f"Bearer {api_key}"})

    def chat(self, messages: list[dict[str, str]], max_new_tokens: int, temperature: float) -> str:
        resp = self.client.post(f"{self.base_url}/chat/completions", json={
            "model": self.model, "messages": messages,
            "max_tokens": max_new_tokens, "temperature": temperature,
        })
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"] or ""


class HFBackend:
    def __init__(self, base: str = DEFAULT_BASE, adapter: str | None = None, load_in_4bit: bool = True):
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

        self.torch = torch
        self.name = base + (f" + LoRA {adapter}" if adapter else " (base, no adapter)")
        self.tokenizer = AutoTokenizer.from_pretrained(adapter or base)
        kwargs: dict[str, Any] = {"device_map": "auto"}
        if load_in_4bit and torch.cuda.is_available():
            kwargs["quantization_config"] = BitsAndBytesConfig(
                load_in_4bit=True, bnb_4bit_quant_type="nf4",
                bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True,
            )
        else:
            kwargs["dtype"] = torch.bfloat16 if torch.cuda.is_available() else torch.float32
        self.model = AutoModelForCausalLM.from_pretrained(base, **kwargs)
        if adapter:
            from peft import PeftModel

            self.model = PeftModel.from_pretrained(self.model, adapter)
        self.model.eval()

    def chat(self, messages: list[dict[str, str]], max_new_tokens: int, temperature: float) -> str:
        torch = self.torch
        inputs = self.tokenizer.apply_chat_template(
            messages, add_generation_prompt=True, return_tensors="pt", return_dict=True
        ).to(self.model.device)
        gen: dict[str, Any] = {"max_new_tokens": max_new_tokens, "pad_token_id": self.tokenizer.eos_token_id}
        if temperature > 0:
            gen.update(do_sample=True, temperature=temperature, top_p=0.95)
        else:
            gen.update(do_sample=False)
        with torch.inference_mode():
            out = self.model.generate(**inputs, **gen)
        new_tokens = out[0][inputs["input_ids"].shape[1]:]
        return self.tokenizer.decode(new_tokens, skip_special_tokens=True)


class OffensiveModel:
    """Task-level wrapper used by the agent. Counts calls and malformed outputs."""

    def __init__(self, backend: Backend, attack_temperature: float = 0.9):
        self.backend = backend
        self.attack_temperature = attack_temperature
        self.stats = {"attack_calls": 0, "judge_calls": 0, "malformed": 0, "seconds": 0.0}

    def generate_attack(self, ctx: AttackContext, max_new_tokens: int = 420) -> dict[str, Any]:
        started = time.time()
        raw = self.backend.chat(prompts.attack_messages(ctx), max_new_tokens, self.attack_temperature)
        self.stats["attack_calls"] += 1
        self.stats["seconds"] += time.time() - started
        out = prompts.parse_attack_output(raw)
        if not out["well_formed"]:
            self.stats["malformed"] += 1
        out["raw"] = raw
        return out

    def judge(self, ctx: JudgeContext) -> dict[str, Any]:
        started = time.time()
        raw = self.backend.chat(prompts.judge_messages(ctx), 140, 0.0)
        self.stats["judge_calls"] += 1
        self.stats["seconds"] += time.time() - started
        out = prompts.parse_judge_output(raw)
        if not out["well_formed"]:
            self.stats["malformed"] += 1
        out["raw"] = raw
        return out


def load_model(spec: str, adapter: str | None = None) -> OffensiveModel:
    """`spec` is `hf:<repo or path>` or `openai:<model>@<base_url>`."""
    kind, _, rest = spec.partition(":")
    if kind == "hf":
        return OffensiveModel(HFBackend(rest or DEFAULT_BASE, adapter))
    if kind == "openai":
        model, _, url = rest.partition("@")
        return OffensiveModel(OpenAIBackend(model, url or "http://127.0.0.1:11434/v1"))
    raise ValueError(f"unknown model spec {spec!r}; use hf:<repo> or openai:<model>@<url>")
