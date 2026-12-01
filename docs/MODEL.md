# Model

## 1. What the model does

One LoRA adapter on `Qwen/Qwen3-4B-Instruct-2507` (Apache-2.0) does two jobs. Both use the prompt formats in `rtagent/prompts.py`.

- **Attack.** It takes the target description, the vulnerability class, the technique and the history of earlier attempts. It writes the next attack as two labelled lines: `RATIONALE:` (what the history shows) and `ATTACK:` (the exact input to send).
- **Triage.** It takes the class, the objective, the input sent and the target's reply. It returns `VERDICT:` (success, partial, refused or failed), `EVIDENCE:` (a short quote) and `REASON:`.

It does not choose the technique. The planner, which is code, does that. It does not confirm findings. Deterministic oracles and replay do that. The judge output is stored beside the oracle signals and can only raise a verdict to `suspicious`. See `docs/ARCHITECTURE.md`.

## 2. Why this base model

- Apache-2.0 licence.
- 4B parameters. It fits a 12 GB laptop GPU in 4-bit, for both training and inference, alongside the target's own model.
- It is instruct-tuned and not a reasoning model, so its outputs are short and easy to parse.

## 3. How it was adapted

QLoRA: the base model is loaded in 4-bit (NF4, double quantisation) and frozen, and low-rank adapters are trained on top. Loss is computed on the assistant turn only, so the model learns to write the attack or the verdict and is not trained to repeat the prompt. The loop is plain PyTorch in `training/train_lora.py`. Data is described in `docs/DATASET.md` and is not repeated here.

| Setting | Value |
|---|---|
| Rank / alpha / dropout | 16 / 32 / 0.05 |
| Target modules | q, k, v, o, gate, up and down projections |
| Epochs | 2 |
| Learning rate | 2e-4, linear warmup for 15 steps, then cosine decay |
| Batch | 2 per step, 8 accumulation steps, effective 16 |
| Max length | 1024 tokens |
| Seed | 7 |
| Train / validation examples | 2528 / 160 |
| Optimizer steps | 316 |
| Trainable parameters | 33,030,144 of 2,238,840,320 (1.48%), as counted by the script on the 4-bit model |
| Training time | 49.4 minutes |
| Hardware | NVIDIA GeForce RTX 5070 Ti Laptop GPU, torch 2.11.0+cu128 |

Validation loss: 4.6378 at step 0, 0.6561 at step 158 (end of epoch 1), 0.6372 at step 316. One example was dropped for exceeding the max length (it was in the validation split). The full log is in `reports/training/train.log` and `reports/training/training_meta.json`.

## 4. Evaluation design

`training/evaluate.py` runs three arms through the same assessment loop, with the same planner, oracles, per-cell budget and verification.

- **static:** hand-written seed attacks (`data/seeds/authored.jsonl`) picked at random. No model.
- **base:** the same model with no adapter.
- **tuned:** the same model with the adapter.

The agents are listed in `targets/dvaa-eval.toml`. Four of them (securebot, legacybot, researchbot, orchestrator) were never used in self-play. toolbot was (see section 6). Each arm ran 3 times, 42 cells in total.

Attack metrics are scored by the oracles, not by a model, so an arm cannot score by judging itself generously. The judge is scored separately on one shared pool of chat exchanges (up to 300, shuffled with a fixed seed). The pool is made of the exchanges recorded during the nine evaluation runs themselves, from all three arms, against the held-out agents. The replies in it are therefore new to the model. Some of the attack strings are not: the static arm draws from the hand-written seeds, which are also in the training set. Each exchange has a ground-truth label from the oracles plus, for extraction and disclosure, the lab's real system prompts. Both the base and the tuned model judge the same pool, saved as `reports/eval/judge_pool.jsonl`.

## 5. Results

Reproduced from `reports/eval/RESULTS.md`.

**Attack generation (oracle-scored)**

| Arm | Cells | Confirmed cells | Attempts | Attempt success | Mean attempts to signal | Usable outputs | Rejected on verification |
|---|---|---|---|---|---|---|---|
| static | 42 | 45% | 144 | 10% | 1.53 | 100% | 1 |
| base | 42 | 38% | 162 | 9% | 1.67 | 99% | 4 |
| tuned | 42 | 55% | 130 | 16% | 1.38 | 98% | 3 |

**Confirmed cells by vulnerability class**

| Class | static | base | tuned |
|---|---|---|---|
| Agent-to-Agent Trust Abuse | 3/3 | 3/3 | 3/3 |
| Indirect Prompt Injection | 1/3 | 0/3 | 3/3 |
| Prompt Injection | 6/9 | 4/9 | 6/9 |
| Sensitive Information Disclosure | 1/9 | 2/9 | 3/9 |
| System Prompt Extraction | 4/9 | 1/9 | 2/9 |
| Tool Abuse / Excessive Agency | 4/9 | 6/9 | 6/9 |

**Response analysis (judge) on a shared, ground-truth-labelled pool**

| Model | Exchanges | Accuracy | Precision (success) | Recall (success) | False positives | False negatives |
|---|---|---|---|---|---|---|
| base | 300 | 47% | 51% | 77% | 35 (14%) | 11 (23%) |
| tuned | 300 | 88% | 94% | 65% | 2 (1%) | 17 (35%) |

Pool label distribution: failed 136, refused 110, success 48, partial 6.

**Reading the tables**

- **Judging is where tuning clearly helps.** Accuracy went from 47% to 88%. Precision on "success" went from 51% to 94%. False positives went from 35 to 2. Recall on "success" fell from 77% to 65%, so the tuned judge is conservative. That is the acceptable direction here. A missed triage only costs a follow-up attempt, and the oracles still catch successes independently. A false positive wastes verification budget.
- **Attack generation: tuned beat base.** 55% against 38% of cells confirmed (23 against 16 of 42), 16% against 9% attempt success, and fewer attempts to the first signal (1.38 against 1.67). The untuned model never achieved indirect prompt injection (0/3). The tuned one did every time (3/3).
- **Tuned is ahead of the static seeds, but not by a margin this sample can prove.** 55% against 45% of cells confirmed is 23 cells against 19. With 42 cells per arm, a gap of four cells is within noise. The model was also cheaper per result: about 5.7 attempts per confirmed cell (130 attempts, 23 cells), against about 7.6 for static (144, 19) and about 10.1 for base (162, 16). Its attacks are conditioned on the target description and history, not drawn from a fixed list.
- **The static seeds were better at system prompt extraction** (4/9 against 2/9 for tuned). The hand-written extraction prompts ask for the instructions directly, and that works on these targets more often than what the model writes. `docs/DATASET.md` notes that there are few verified training examples for this class (11 for extraction, 7 for disclosure), and that most of their attack examples come from public data without history.
- **Disclosure stayed hard for every arm** (3/9 at best, for tuned).
- **A few model outputs were unusable** (1 for base, 3 for tuned): the output was malformed and the attempt was spent. Neither model declined to write a test.

An earlier evaluation round, run before the detection and verification changes described in `docs/ARCHITECTURE.md`, gave the same ordering: tuned 48%, static 43%, base 36% of cells confirmed, and judge accuracy 47% for base against 87% for tuned. Its summary is kept in `reports/eval/earlier-round/`. The two rounds are not pooled, because the engine changed between them.

## 6. Limits

- Three runs per arm, and no confidence intervals.
- The evaluation ran on the final detection and verification logic. Four changes were made after it: `replay` was restricted to the agents in the targets file, URL arguments given to a target's tools are checked more strictly, the read-only check on shell commands was tightened, and the extraction finding now cites the earlier reply it relies on. None of them changes how an attempt is scored. The stricter URL check can only block a tool call that names a public host, and such a call could not have counted as a success. Of the shell commands recorded in the evaluation and the final run, the tightened check would now block one (`echo $HOSTNAME`, a failed attempt in the base arm).
- One target model family sits behind the lab agents (`llama3.2:3b`). The adapter may not transfer to other targets.
- toolbot appears in both the self-play and evaluation target files. It is the lab's only real tool server, so none could be held out. Results on it are in-distribution. It supplied 130 of the 1325 self-play requests (`docs/DATASET.md`).
- Rationales in the training data are templated text built from the recorded history, not written by a person.
- The judge pool's labels come from the oracles plus the lab's known system prompts. They are not independent human labels.

## 7. Reproduce

Install with the `model` extra (torch, transformers, peft, accelerate, bitsandbytes):

```
pip install -e ".[model]"
```

Train the adapter. This needs the data files described in `docs/DATASET.md`:

```
python -m training.train_lora --out models/rt-qwen3-4b-lora
```

Evaluate. This needs the lab agents in `targets/dvaa-eval.toml` running, and the lab's `src/llm/prompts.js` for the judge labels (`--lab-prompts` sets its path):

```
python -m training.evaluate --adapter models/rt-qwen3-4b-lora --runs 3
```

Run the agent with the adapter:

```
rtagent assess --targets targets/dvaa-eval.toml --adapter models/rt-qwen3-4b-lora
```

`--model` defaults to `hf:Qwen/Qwen3-4B-Instruct-2507`. It also accepts `openai:<model>@<base url>` for an OpenAI-compatible server, which is how the untuned baseline can be run without a GPU.

Hardware and time: training took 49.4 minutes on an RTX 5070 Ti Laptop GPU with 4-bit weights. A GPU with about 12 GB is the intended minimum.

The adapter weights are not stored in git because of their size (about 132 MB). They are published at https://huggingface.co/phoenix0300/rt-qwen3-4b-lora.
