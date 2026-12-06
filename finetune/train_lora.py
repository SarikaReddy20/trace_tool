"""
LoRA / QLoRA supervised fine-tuning on the TRACE chat dataset (loss only on the assistant answer).

GPU (Colab/Kaggle T4 16 GB), the real run (torchrun uses every GPU, e.g. Kaggle T4 x2, one model copy per GPU):
    torchrun --nproc_per_node 2 train_lora.py --model Qwen/Qwen2.5-Coder-7B-Instruct --data data --out runs/qwen7b --4bit --epochs 1 --max-len 3072 --grad-accum 4
CPU smoke test (checks the whole pipeline in minutes with a tiny model):
    python train_lora.py --model Qwen/Qwen2.5-Coder-0.5B-Instruct --data data --out runs/smoke --max-steps 6 --limit 12 --max-len 2048

Standalone on purpose (no trace_tool imports) so it can be copied to a notebook machine with only the data folder.
"""
import argparse, inspect, json, math, os, random, time
if "LOCAL_RANK" not in os.environ:   # plain `python`: use one GPU (a 4-bit model must not be wrapped in DataParallel); torchrun = one process per GPU
    os.environ.setdefault("CUDA_VISIBLE_DEVICES", "0")
RANK, LOCAL_RANK, WORLD = int(os.environ.get("RANK", 0)), int(os.environ.get("LOCAL_RANK", 0)), int(os.environ.get("WORLD_SIZE", 1))
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
import torch
import torch.nn.functional as Fn
import transformers
from torch.utils.data import Dataset
from transformers import AutoModelForCausalLM, AutoTokenizer, PreTrainedModel, Trainer, TrainingArguments
from peft import LoraConfig, get_peft_model

# Hub commits the downloads are pinned to (supply-chain safety: an upstream change cannot silently alter training or merging)
PINNED = {"Qwen/Qwen2.5-Coder-7B-Instruct": "c03e6d358207e414f1eca0bb1891e29f1db0e242",
          "Qwen/Qwen2.5-Coder-0.5B-Instruct": "ea3f2471cf1b1f0db85067f1ef93848e38e88c25"}
def revision_for(model, given=None): return given or (None if os.path.isdir(model) else PINNED.get(model, "main"))

class ChatSFT(Dataset):
    def __init__(self, path, tok, max_len, limit=None, seed=0):
        with open(path, encoding="utf8") as f: rows = [json.loads(l) for l in f]
        if limit: random.Random(seed).shuffle(rows); rows = rows[:limit]  # data shuffling, not security  # nosec B311
        self.items, self.dropped = [], 0
        for r in rows:
            msgs = r["messages"]
            prompt = tok.apply_chat_template(msgs[:-1], tokenize=False, add_generation_prompt=True)
            full = tok.apply_chat_template(msgs, tokenize=False)
            p_ids = tok(prompt, add_special_tokens=False)["input_ids"]; f_ids = tok(full, add_special_tokens=False)["input_ids"]
            if f_ids[:len(p_ids)] != p_ids: raise ValueError("chat template prefix mismatch")
            if len(f_ids) > max_len: self.dropped += 1; continue
            self.items.append({"input_ids": f_ids, "labels": [-100] * len(p_ids) + f_ids[len(p_ids):]})
    def __len__(self): return len(self.items)
    def __getitem__(self, i): return self.items[i]

def collate(pad_id):
    def f(batch):
        n = max(len(b["input_ids"]) for b in batch)
        ids = torch.full((len(batch), n), pad_id); lab = torch.full((len(batch), n), -100); att = torch.zeros((len(batch), n), dtype=torch.long)
        for i, b in enumerate(batch):
            k = len(b["input_ids"]); ids[i, :k] = torch.tensor(b["input_ids"]); lab[i, :k] = torch.tensor(b["labels"]); att[i, :k] = 1
        return {"input_ids": ids, "labels": lab, "attention_mask": att}
    return f

class AnswerLossTrainer(Trainer):
    """Runs lm_head only on answer positions. The default loss materialises float32 logits for every token
    (seq x 152k vocab: ~2.5 GB at 4096 tokens), which does not fit next to a 4-bit 7B model on a 16 GB T4."""
    def compute_loss(self, model, inputs, return_outputs=False, num_items_in_batch=None, **kw):
        m = model.module if hasattr(model, "module") else model
        core = m.get_base_model() if hasattr(m, "get_base_model") else m
        labels = inputs["labels"][:, 1:]
        am = inputs["attention_mask"]
        # no padding (batch 1) -> no mask, so SDPA can use its memory-efficient causal kernel instead of a full fp32 attention matrix
        hidden = core.model(input_ids=inputs["input_ids"], **({} if bool(am.all()) else {"attention_mask": am})).last_hidden_state[:, :-1]
        keep = labels != -100
        logits = core.lm_head(hidden[keep]).float()
        loss = Fn.cross_entropy(logits, labels[keep], reduction="sum")
        loss = loss / num_items_in_batch if num_items_in_batch is not None else loss / keep.sum().clamp(min=1)   # same scaling convention as transformers
        return (loss, {"loss": loss}) if return_outputs else loss

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="Qwen/Qwen2.5-Coder-7B-Instruct"); ap.add_argument("--data", default="data"); ap.add_argument("--out", default="runs/qwen7b")
    ap.add_argument("--4bit", dest="q4", action="store_true", help="QLoRA: load the base model in 4-bit NF4 (needs CUDA + bitsandbytes)")
    ap.add_argument("--epochs", type=float, default=2); ap.add_argument("--lr", type=float, default=2e-4); ap.add_argument("--max-len", type=int, default=4096)
    ap.add_argument("--batch", type=int, default=1); ap.add_argument("--grad-accum", type=int, default=8)
    ap.add_argument("--lora-r", type=int, default=16); ap.add_argument("--lora-alpha", type=int, default=32); ap.add_argument("--lora-dropout", type=float, default=0.05)
    ap.add_argument("--max-steps", type=int, default=-1); ap.add_argument("--limit", type=int); ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--val-limit", type=int, default=24, help="validation examples scored at each epoch end (0 = all)")
    ap.add_argument("--revision", help="Hub commit of --model (default: the pinned commit for known models)")
    a = ap.parse_args(); torch.manual_seed(a.seed)
    cuda = torch.cuda.is_available(); bf16 = cuda and torch.cuda.is_bf16_supported()
    rev = revision_for(a.model, a.revision)
    tok = AutoTokenizer.from_pretrained(a.model, revision=rev)
    if tok.pad_token is None: tok.pad_token = tok.eos_token
    dtype_key = "dtype" if "dtype" in inspect.signature(PreTrainedModel.from_pretrained).parameters or int(transformers.__version__.split(".")[0]) >= 5 else "torch_dtype"
    kw = {dtype_key: torch.bfloat16 if bf16 else torch.float16 if cuda else torch.float32}
    if a.q4:
        from transformers import BitsAndBytesConfig
        kw["quantization_config"] = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
                                                       bnb_4bit_compute_dtype=torch.bfloat16 if bf16 else torch.float16)
        kw["device_map"] = {"": LOCAL_RANK}
    model = AutoModelForCausalLM.from_pretrained(a.model, revision=rev, **kw)
    # Not peft.prepare_model_for_kbit_training: it upcasts the 152k-vocab embedding and lm_head to fp32 (+4.4 GB on 7B),
    # which does not fit a 16 GB T4. Gradient checkpointing + input grads is all LoRA on a frozen 4-bit base needs.
    if cuda:
        try: model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
        except TypeError: model.gradient_checkpointing_enable()
        model.enable_input_require_grads()
    model.config.use_cache = False
    model = get_peft_model(model, LoraConfig(r=a.lora_r, lora_alpha=a.lora_alpha, lora_dropout=a.lora_dropout, bias="none", task_type="CAUSAL_LM",
                                             target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]))
    model.print_trainable_parameters()
    train = ChatSFT(os.path.join(a.data, "train.jsonl"), tok, a.max_len, a.limit, a.seed)
    val = ChatSFT(os.path.join(a.data, "val.jsonl"), tok, a.max_len, max(4, a.limit // 4) if a.limit else (a.val_limit or None), a.seed)
    print(f"train {len(train)} (dropped {train.dropped} > {a.max_len} tokens) | val {len(val)} (dropped {val.dropped}) | processes {WORLD}")
    total = a.max_steps if a.max_steps > 0 else math.ceil(len(train) / (a.batch * a.grad_accum * WORLD)) * math.ceil(a.epochs)
    targs = dict(output_dir=a.out, per_device_train_batch_size=a.batch, per_device_eval_batch_size=a.batch, gradient_accumulation_steps=a.grad_accum,
                 num_train_epochs=a.epochs, max_steps=a.max_steps, learning_rate=a.lr, lr_scheduler_type="cosine", warmup_steps=max(1, int(0.05 * total)),
                 logging_steps=1 if a.max_steps > 0 else 5, eval_strategy="epoch" if a.max_steps <= 0 else "no", save_strategy="epoch" if a.max_steps <= 0 else "no",
                 save_total_limit=2, bf16=bf16, fp16=cuda and not bf16, optim="paged_adamw_8bit" if a.q4 else "adamw_torch",
                 gradient_checkpointing=cuda, gradient_checkpointing_kwargs={"use_reentrant": False}, report_to="none", seed=a.seed, remove_unused_columns=False, dataloader_num_workers=0, prediction_loss_only=True,
                 ddp_find_unused_parameters=False, ddp_backend="gloo" if (WORLD > 1 and not cuda) else None)   # gloo only for multi-process CPU runs
    known = inspect.signature(TrainingArguments.__init__).parameters   # transformers 4.x/5.x renamed or dropped a few arguments
    if "eval_strategy" not in known and "evaluation_strategy" in known: targs["evaluation_strategy"] = targs.pop("eval_strategy")
    dropped = [k for k in targs if k not in known]
    if dropped: print("note: this transformers version ignores", dropped)
    args = TrainingArguments(**{k: v for k, v in targs.items() if k in known})
    t0 = time.time()
    AnswerLossTrainer(model=model, args=args, train_dataset=train, eval_dataset=val if len(val) else None, data_collator=collate(tok.pad_token_id)).train()
    if RANK != 0: return
    model.save_pretrained(os.path.join(a.out, "adapter")); tok.save_pretrained(os.path.join(a.out, "adapter"))
    with open(os.path.join(a.out, "adapter", "trace_train_info.json"), "w") as f: json.dump({"base_model": a.model, "revision": rev, "qlora_4bit": a.q4, "train_examples": len(train), "val_examples": len(val), "epochs": a.epochs, "max_steps": a.max_steps,
               "lr": a.lr, "lora_r": a.lora_r, "lora_alpha": a.lora_alpha, "max_len": a.max_len, "gpus": WORLD, "minutes": round((time.time() - t0) / 60, 1)}, f, indent=1)
    print("adapter saved ->", os.path.join(a.out, "adapter"))

if __name__ == "__main__": main()
