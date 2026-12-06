# TRACE fine-tuning (QLoRA on Qwen2.5-Coder-7B-Instruct)

Goal: a small open model that, given TRACE's compact architecture text and the rule findings, proposes the
threats the rules miss (as `additional_threats`) with valid ids, and writes short why/fix notes. Same prompt,
same JSON schema and same validation as `llm.py`, so the tuned model drops in with `--llm ollama --model trace-qwen`.

## Pipeline

| Step | Command | Where |
|---|---|---|
| 1. Benchmark repos | cloned into `Desktop/trace_bench/` (see table below) | PC |
| 2. Dataset | `python -m trace_tool.finetune.build_dataset` | PC, ~2 min |
| 3. Training kit | `python -m trace_tool.finetune.make_kit` -> `finetune/dist/trace_finetune_kit.zip` | PC |
| 4. QLoRA training + merge + GGUF Q4_K_M | upload the zip to Kaggle (recommended) or Colab, run `TRACE_finetune.ipynb` | GPU, ~2-3 h |
| 5. Install in Ollama | `python -m trace_tool.finetune.install_ollama --gguf trace-qwen-Q4_K_M.gguf` | PC |
| 4b/5. *Alternative to the Kaggle export:* adapter only -> Ollama | `python -m trace_tool.finetune.export_local --adapter <adapter folder or trace-qwen-adapter.zip>` (merges into Ollama's qwen2.5-coder:7b GGUF with llama.cpp `export-lora`, re-quantises to Q4_K_M, registers `trace-qwen`; ~160 MB download instead of 4.7 GB) | PC, ~20-40 min |
| 6. Evaluate | `python -m trace_tool.finetune.evaluate --models qwen2.5-coder:7b trace-qwen` | PC |

Run all `python -m trace_tool...` commands from the folder that contains `trace_tool/` (the Desktop).

## Data

**Inputs** are produced by the real pipeline (`extract -> build_arch -> run_rules -> compact`) and formatted with
`llm.user_prompt`, the exact message the tool sends at run time.

**Training labels (teacher, `teacher.py`)**: ten expert threat patterns over the architecture graph that the rule
engine does *not* implement (unauthenticated read of personal data, missing function-level authorisation, mass
assignment, plaintext outbound calls, unrestricted upload, account-recovery abuse, automated sign-up, JWT without
revocation, secrets in query strings, identifier linking across third parties). Each label only uses facts visible
in the prompt and cites ids that exist there, so it always passes `llm.enrich` validation. Notes (why/fix) are
generated for the top four rule findings from the finding's entry point, sink and mitigation.

**Augmentation**: in 25% of training examples one or two rule findings are removed from the prompt and become
targets, teaching the model to reason from the architecture to STRIDE/LINDDUN threats rather than only pattern-match.

**Sources**
- Synthetic apps (`synth.py`): 700 random Express/Flask apps (single- and multi-file, session or JWT auth, optional
  helmet/rate-limit/CSRF/logging/hashing/validation/TLS/CORS, outbound services, injected flaws).
- Real repos, with file-subset variants for train/val: vulpy, dvws-node, vulnerable-node, flask-realworld-example-app,
  hackathon-starter, node-express-boilerplate, node-express-mongoose-demo (train); vuln-nodejs-app, microblog (val).

**Split (by source repo, no leakage)**

| Split | Examples | Contents |
|---|---|---|
| train | 621 | 560 synthetic + 61 from 7 real repos |
| val | 78 | 70 synthetic + 8 from 2 real repos |
| test | 73 | 70 synthetic + NodeGoat, dvna, Vulnerable-Flask-App (full repos) |

The test split never leaves the PC (`make_kit` packs only train/val).

**Gold labels for the test repos (`../evaluation/gold/*.json`)** are written from each project's documented vulnerabilities, not
from TRACE output. A finding matches a gold item when framework/category agree, it cites one of the item's routes or
files (or an absence/package record for configuration-level items) and its title/rationale matches the item's
keywords.

## Training setup

`train_lora.py` (plain transformers + peft; works with transformers 4.x and 5.x): base
`Qwen/Qwen2.5-Coder-7B-Instruct` in 4-bit NF4 with double quantisation, LoRA r=16, alpha=32, dropout 0.05 on
q/k/v/o/gate/up/down projections (~40M trainable parameters), loss on the assistant answer only (lm_head run only on
answer tokens), lr 2e-4 cosine, 1 epoch, effective batch 8 (2 GPUs x grad-accum 4 via torchrun), max length 3072 tokens
(604 of 621 examples), paged 8-bit AdamW, non-reentrant gradient checkpointing. Embedding/lm_head stay fp16 (PEFT's
`prepare_model_for_kbit_training` upcasts them to fp32, +4.4 GB, which does not fit a 16 GB T4). First Kaggle attempt on
one T4: ~46 tokens/s (~7.7 h per epoch), hence 1 epoch on both GPUs.

Export: current Ollama (0.40) rejects LoRA adapters ("LoRA adapters are no longer supported"), so the notebook merges
the adapter into the base (`merge_export.py`, CPU float16, ~16 GB RAM), converts it with `llama.cpp/convert_hf_to_gguf.py`
and quantises to Q4_K_M with `llama-quantize` (~4.7 GB). `install_ollama.py` imports that GGUF and copies the chat
template/stop tokens from `qwen2.5-coder:7b`, so prompts are formatted exactly as in training.

## Verified on this PC (CPU, no GPU)

The whole chain was run with `Qwen2.5-Coder-0.5B-Instruct` (6 LoRA steps on 12 examples, 17 min): training
(loss 1.87 -> 1.56), adapter save, merge, GGUF conversion, Ollama import, and TRACE calling the model. The tiny model
already emits the target JSON structure but does not stop in time, as expected from 6 steps; `llm.py` now caps
Ollama output at 2048 tokens so a runaway model cannot hang a run. Not verifiable here: 4-bit (bitsandbytes needs
CUDA) and the 7B run itself. (A single-process CPU run no longer asks for the `gloo` distributed backend, which
newer `accelerate` rejected.)

## Results

Raw outputs in `results/`. Measured on this PC (CPU, Ollama). Training: 76 optimizer steps, 1 epoch on Kaggle 2x T4,
~4 h 47 min, loss 0.71 -> 0.016; the adapter was merged locally with `export_local` (Q4_K_M).

| Benchmark (gold items) | Rules only (+ offline OSV) | Rules + base qwen2.5-coder:7b | Rules + trace-qwen (fine-tuned) |
|---|---|---|---|
| NodeGoat (17) | 14 | 14 (5/5 accepted, 3 match gold) | 14 (5/5 accepted, 3 match gold) |
| dvna (15) | 8 | 9 (5/5 accepted, +1 new: G4) | 8 (2/5 accepted, 0 match gold) |
| Vulnerable-Flask-App (14) | 9 | 9 (5/5 accepted, 3 match gold) | 10 (4/5 accepted, +1 new) |
| **Total (46)** | **31 (67%)** | **32 (70%)** | **32 (70%)** |

Synthetic test split (5 apps, teacher labels):

| Model | Precision | Recall | F1 | Proposals rejected | s / app |
|---|---|---|---|---|---|
| qwen2.5-coder:7b | 0.21 | 0.31 | 0.25 | 4% | 190 |
| trace-qwen | 0.30 | 0.19 | 0.23 | 60% | 136 |

Reading: fine-tuning made the model more precise and ~30% faster (shorter, schema-conformant answers) but it proposes
fewer threats; overall F1 is about the same and both reach 32/46 on the real apps. Most rejected trace-qwen proposals
cite *finding* ids (`T4`) as evidence instead of architecture ids; the validator correctly rejects them. Edge notation
copied from the flow lines (`"E3>C1"`) is split into ids before validation (`llm.id_list`), for every model alike.
Small data (621 examples from 10 teacher patterns, loss 0.016 = overfitting), 4-bit training plus a second 4-bit
quantisation, and a small test set (differences of 1-2 items are noise) explain the result.

Re-run: `python -m trace_tool.finetune.evaluate --models qwen2.5-coder:7b trace-qwen --synth-limit 5`. The full
Objective 3 comparison with baselines is `python -m trace_tool.evaluation` (see the main README).

## Supply-chain hardening

- `train_lora.py`, `merge_export.py` and the notebook download the base model at a pinned Hub commit
  (`Qwen/Qwen2.5-Coder-7B-Instruct@c03e6d35`, the revision the adapter was trained on); `--revision` overrides it.
- The notebook installs `transformers>=5.10`, `accelerate>=1.14.1`, `sentencepiece>=0.2.1`: the lowest versions with no
  known advisories in OSV (the earlier floors `transformers>=4.45`, `accelerate>=0.34` allowed vulnerable versions).
- `export_local.py` refuses zip entries that would extract outside its folder, and model names are validated before
  they reach `ollama`.

## Limitations

- Training labels come from an automatic teacher, so the model learns those patterns plus the hidden-finding task;
  the independent check is the hand-written gold on the three held-out benchmarks.
- The gold labels were written by one person from public documentation; matching uses keywords and categories, so
  borderline classifications (e.g. IDOR as Elevation of Privilege vs Information Disclosure) are allowed via a list.
- Synthetic apps share code templates, so the model sees more synthetic than real structure (560 vs 61 train examples).
- The teacher patterns could also be added as deterministic rules; the fine-tuning experiment measures whether a 7B
  model can learn and generalise them (and the output format) from the compact representation.
