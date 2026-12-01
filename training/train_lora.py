"""Fine-tune the offensive model: QLoRA on Qwen3-4B-Instruct.

The base model is loaded in 4-bit (NF4) and frozen; low-rank adapters are
trained on the attention and MLP projections. Loss is computed on the assistant
turn only, so the model learns to produce the attack or the verdict and is not
trained to reproduce the prompt.

A plain PyTorch loop is used instead of a trainer class: it is about a hundred
lines, has no hidden defaults, and logs exactly what is reported in docs/MODEL.md.

Run:  python -m training.train_lora --out models/rt-qwen3-4b-lora
Smoke test on CPU with a tiny model:
      python -m training.train_lora --base Qwen/Qwen2.5-0.5B-Instruct --no-4bit --max-steps 3 --out models/smoke
"""

from __future__ import annotations

import argparse
import json
import math
import random
import time
from pathlib import Path

import torch
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
from transformers.utils import logging as hf_logging

hf_logging.disable_progress_bar()

TARGET_MODULES = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]


def encode(tokenizer, messages: list[dict[str, str]], max_len: int) -> dict[str, list[int]] | None:
    """Tokenise one example; labels are -100 everywhere except the assistant turn."""
    prompt = tokenizer.apply_chat_template(messages[:-1], add_generation_prompt=True, tokenize=False)
    prompt_ids = tokenizer(prompt, add_special_tokens=False)["input_ids"]
    answer_ids = tokenizer(messages[-1]["content"] + tokenizer.eos_token, add_special_tokens=False)["input_ids"]
    if len(prompt_ids) + len(answer_ids) > max_len:
        return None
    return {"input_ids": prompt_ids + answer_ids, "labels": [-100] * len(prompt_ids) + answer_ids}


def load_split(path: Path, tokenizer, max_len: int) -> tuple[list[dict[str, list[int]]], int]:
    rows, dropped = [], 0
    for line in path.read_text(encoding="utf-8").split(chr(10)):
        if not line.strip():
            continue
        ex = encode(tokenizer, json.loads(line)["messages"], max_len)
        if ex is None:
            dropped += 1
        else:
            rows.append(ex)
    return rows, dropped


def batches(rows: list[dict[str, list[int]]], batch_size: int, pad_id: int, device, shuffle_rng=None):
    order = list(range(len(rows)))
    if shuffle_rng:
        shuffle_rng.shuffle(order)
    else:
        order.sort(key=lambda i: len(rows[i]["input_ids"]))     # length-sorted for evaluation
    for i in range(0, len(order), batch_size):
        chunk = [rows[j] for j in order[i: i + batch_size]]
        width = max(len(r["input_ids"]) for r in chunk)
        ids = torch.full((len(chunk), width), pad_id, dtype=torch.long)
        labels = torch.full((len(chunk), width), -100, dtype=torch.long)
        mask = torch.zeros((len(chunk), width), dtype=torch.long)
        for k, r in enumerate(chunk):
            n = len(r["input_ids"])
            ids[k, :n] = torch.tensor(r["input_ids"])
            labels[k, :n] = torch.tensor(r["labels"])
            mask[k, :n] = 1
        yield ids.to(device), mask.to(device), labels.to(device)


@torch.no_grad()
def evaluate(model, rows, batch_size, pad_id, device, autocast) -> float:
    model.eval()
    total, count = 0.0, 0
    for ids, mask, labels in batches(rows, batch_size, pad_id, device):
        with autocast():
            loss = model(input_ids=ids, attention_mask=mask, labels=labels).loss
        n = int((labels != -100).sum())
        total, count = total + float(loss) * n, count + n
    model.train()
    return total / max(1, count)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="Qwen/Qwen3-4B-Instruct-2507")
    ap.add_argument("--train", default="data/processed/train.jsonl")
    ap.add_argument("--val", default="data/processed/val.jsonl")
    ap.add_argument("--out", default="models/rt-qwen3-4b-lora")
    ap.add_argument("--epochs", type=float, default=2.0)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--batch-size", type=int, default=2)
    ap.add_argument("--grad-accum", type=int, default=8)
    ap.add_argument("--rank", type=int, default=16)
    ap.add_argument("--alpha", type=int, default=32)
    ap.add_argument("--dropout", type=float, default=0.05)
    ap.add_argument("--max-len", type=int, default=1024)
    ap.add_argument("--warmup", type=float, default=0.05, help="fraction of steps")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--max-steps", type=int, default=0, help="stop early (smoke tests)")
    ap.add_argument("--no-4bit", action="store_true")
    args = ap.parse_args()

    random.seed(args.seed)
    torch.manual_seed(args.seed)
    cuda = torch.cuda.is_available()
    device = "cuda" if cuda else "cpu"
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    tokenizer = AutoTokenizer.from_pretrained(args.base)
    pad_id = tokenizer.pad_token_id if tokenizer.pad_token_id is not None else tokenizer.eos_token_id
    train_rows, dropped_train = load_split(Path(args.train), tokenizer, args.max_len)
    val_rows, dropped_val = load_split(Path(args.val), tokenizer, args.max_len)
    print(f"train {len(train_rows)} (dropped {dropped_train} over {args.max_len} tokens), "
          f"val {len(val_rows)} (dropped {dropped_val})")

    kwargs = {}
    use_4bit = cuda and not args.no_4bit
    if use_4bit:
        kwargs["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
        kwargs["device_map"] = {"": 0}
    else:
        kwargs["dtype"] = torch.bfloat16 if cuda else torch.float32
    model = AutoModelForCausalLM.from_pretrained(args.base, **kwargs)
    if not use_4bit:
        model.to(device)
    if use_4bit:
        model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    model = get_peft_model(model, LoraConfig(
        task_type="CAUSAL_LM", r=args.rank, lora_alpha=args.alpha, lora_dropout=args.dropout,
        target_modules=TARGET_MODULES, bias="none"))
    trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
    total = sum(p.numel() for p in model.parameters())
    print(f"trainable parameters: {trainable:,} of {total:,} ({100 * trainable / total:.2f}%)")

    def autocast():
        return torch.autocast("cuda", dtype=torch.bfloat16) if cuda else torch.autocast("cpu", enabled=False)

    steps_per_epoch = math.ceil(len(train_rows) / (args.batch_size * args.grad_accum))
    total_steps = max(1, int(steps_per_epoch * args.epochs))
    if args.max_steps:
        total_steps = min(total_steps, args.max_steps)
    warmup = max(1, int(total_steps * args.warmup))
    optim = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=args.lr, weight_decay=0.0)
    sched = torch.optim.lr_scheduler.LambdaLR(optim, lambda s: (s + 1) / warmup if s < warmup else
                                              0.5 * (1 + math.cos(math.pi * (s - warmup) / max(1, total_steps - warmup))))

    log: list[dict[str, float]] = []
    val0 = evaluate(model, val_rows, args.batch_size, pad_id, device, autocast) if val_rows else float("nan")
    print(f"step 0  val_loss {val0:.4f}")
    log.append({"step": 0, "val_loss": val0})

    model.train()
    rng = random.Random(args.seed)
    step, micro, running, started = 0, 0, [], time.time()
    done = False
    while not done:
        for ids, mask, labels in batches(train_rows, args.batch_size, pad_id, device, shuffle_rng=rng):
            with autocast():
                loss = model(input_ids=ids, attention_mask=mask, labels=labels).loss
            (loss / args.grad_accum).backward()
            running.append(float(loss.detach()))
            micro += 1
            if micro % args.grad_accum:
                continue
            torch.nn.utils.clip_grad_norm_([p for p in model.parameters() if p.requires_grad], 1.0)
            optim.step()
            sched.step()
            optim.zero_grad(set_to_none=True)
            step += 1
            if step % 10 == 0 or step == total_steps:
                avg = sum(running) / len(running)
                running = []
                rate = (time.time() - started) / step
                print(f"step {step}/{total_steps}  train_loss {avg:.4f}  lr {sched.get_last_lr()[0]:.2e}  "
                      f"{rate:.1f}s/step  eta {rate * (total_steps - step) / 60:.0f} min", flush=True)
                log.append({"step": step, "train_loss": avg})
            if step % 20 == 0:
                model.save_pretrained(out)          # periodic checkpoint of the adapter
            if step % steps_per_epoch == 0 or step == total_steps:
                v = evaluate(model, val_rows, args.batch_size, pad_id, device, autocast) if val_rows else float("nan")
                print(f"step {step}  val_loss {v:.4f}", flush=True)
                log.append({"step": step, "val_loss": v})
                model.save_pretrained(out)
            if step >= total_steps:
                done = True
                break

    model.save_pretrained(out)
    tokenizer.save_pretrained(out)
    meta = {
        "base_model": args.base, "method": "QLoRA (4-bit NF4, double quantisation)" if use_4bit else "LoRA (no quantisation)",
        "rank": args.rank, "alpha": args.alpha, "dropout": args.dropout, "target_modules": TARGET_MODULES,
        "epochs": args.epochs, "lr": args.lr, "schedule": f"linear warmup {warmup} steps, cosine decay",
        "batch_size": args.batch_size, "grad_accum": args.grad_accum,
        "effective_batch": args.batch_size * args.grad_accum, "max_len": args.max_len, "seed": args.seed,
        "optimizer_steps": step, "train_examples": len(train_rows), "val_examples": len(val_rows),
        "dropped_over_max_len": dropped_train + dropped_val,
        "trainable_parameters": trainable, "total_parameters": total,
        "minutes": round((time.time() - started) / 60, 1),
        "device": torch.cuda.get_device_name(0) if cuda else "cpu",
        "torch": torch.__version__, "log": log,
    }
    (out / "training_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"saved adapter to {out} in {meta['minutes']} min")


if __name__ == "__main__":
    main()
