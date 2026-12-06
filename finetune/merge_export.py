"""
Merges a trained LoRA adapter into its base model and writes a plain Hugging Face model folder, ready for
llama.cpp's convert_hf_to_gguf.py (Ollama no longer loads LoRA adapters, so the merged model is imported instead).

    python merge_export.py --base Qwen/Qwen2.5-Coder-7B-Instruct --adapter runs/qwen7b/adapter --out merged

Runs on CPU in float16 (needs ~2x model size in RAM: ~16 GB for 7B, so use Kaggle's 30 GB RAM or Colab High-RAM).
Standalone (no trace_tool imports) so it ships in the training kit.
"""
import argparse, os, shutil
os.environ.setdefault("USE_TF", "0")   # Kaggle preinstalls TensorFlow; transformers must not import it (protobuf clashes)
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel

# Hub commits the downloads are pinned to (supply-chain safety: an upstream change cannot silently alter training or merging)
PINNED = {"Qwen/Qwen2.5-Coder-7B-Instruct": "c03e6d358207e414f1eca0bb1891e29f1db0e242",
          "Qwen/Qwen2.5-Coder-0.5B-Instruct": "ea3f2471cf1b1f0db85067f1ef93848e38e88c25"}
def revision_for(model, given=None): return given or (None if os.path.isdir(model) else PINNED.get(model, "main"))

TOKENIZER_FILES = ["tokenizer.json", "tokenizer_config.json", "vocab.json", "merges.txt", "special_tokens_map.json", "generation_config.json"]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True); ap.add_argument("--adapter", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--dtype", choices=["float16", "bfloat16", "float32"], default="float16")
    ap.add_argument("--revision", help="Hub commit of --base (default: the pinned commit for known models)")
    a = ap.parse_args()
    dt = getattr(torch, a.dtype); rev = revision_for(a.base, a.revision)
    try: model = AutoModelForCausalLM.from_pretrained(a.base, revision=rev, dtype=dt, low_cpu_mem_usage=True)
    except TypeError: model = AutoModelForCausalLM.from_pretrained(a.base, revision=rev, torch_dtype=dt, low_cpu_mem_usage=True)
    model = PeftModel.from_pretrained(model, a.adapter).merge_and_unload()
    model.save_pretrained(a.out, safe_serialization=True, max_shard_size="4GB")
    # LoRA does not change the tokenizer. Copy the base repo's original files rather than re-saving: transformers 5.x writes
    # `extra_special_tokens` as a list, which transformers 4.x (installed by llama.cpp's converter requirements) cannot read.
    try:
        from huggingface_hub import snapshot_download
        src = a.base if os.path.isdir(a.base) else snapshot_download(a.base, revision=rev, allow_patterns=TOKENIZER_FILES)
        copied = [f for f in TOKENIZER_FILES if os.path.isfile(os.path.join(src, f)) and shutil.copy(os.path.join(src, f), a.out)]
        if "tokenizer_config.json" not in copied: raise FileNotFoundError("tokenizer_config.json")
    except Exception as e:
        print("could not copy original tokenizer files, re-saving instead:", e)
        AutoTokenizer.from_pretrained(a.base, revision=rev).save_pretrained(a.out)
    info = os.path.join(a.adapter, "trace_train_info.json")
    if os.path.isfile(info): shutil.copy(info, a.out)
    print("merged model ->", a.out)

if __name__ == "__main__": main()
