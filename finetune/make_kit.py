"""
Packs everything the GPU machine needs into one zip (training script, notebook, train/val data; the test split stays
home so the model never sees it):

    python -m trace_tool.finetune.make_kit        -> finetune/dist/trace_finetune_kit.zip

Upload the zip to Kaggle (Add data -> Upload) or Colab, open TRACE_finetune.ipynb there and run all cells.
"""
import json, os, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))

def cell(src, kind="code"):
    c = {"cell_type": kind, "metadata": {}, "source": src.strip("\n").splitlines(True)}
    if kind == "code": c.update({"execution_count": None, "outputs": []})
    return c

NOTEBOOK = [
    cell("""# TRACE: QLoRA fine-tuning of Qwen2.5-Coder-7B-Instruct

**Inputs** (right panel -> Add Input): the `trace_finetune_kit.zip` dataset (always the latest version), plus, if you already
trained once, the output of that training version (Your Work -> this notebook -> the version that ran ~4.5-5 h).

| Situation | Accelerator | Internet | What happens | Time |
|---|---|---|---|---|
| First run (no trained adapter yet) | GPU T4 x2 | On | train -> merge -> GGUF | ~5.5-6 h |
| Adapter already trained (attached as input) | None | On | reuse adapter -> merge -> GGUF | ~1 h |

Start with **Save Version -> Save & Run All**, and under *Advanced Settings* choose **Save output for this version**.
Every step is safe to re-run: finished steps are skipped.

**Result:** `trace-qwen-Q4_K_M.gguf` (~4.7 GB; `trace-qwen-Q8_0.gguf` ~8 GB if the fallback ran) and `trace_train_info.json`
at the top of the version's **Output** tab. On your PC, from the Desktop folder:
`python -m trace_tool.finetune.install_ollama --gguf trace-qwen-Q4_K_M.gguf`""", "markdown"),
    cell("""!nvidia-smi --query-gpu=name,memory.total --format=csv
!pip -q install "transformers>=5.10" "peft>=0.13" "accelerate>=1.14.1" "bitsandbytes>=0.43" "gguf>=0.17" "sentencepiece>=0.2.1"
# Kaggle ships torchao 0.10; new peft raises "incompatible version of torchao" when merging. Not needed here, so remove it.
!pip -q uninstall -y torchao
import os; os.environ["USE_TF"] = "0"; os.environ["TRANSFORMERS_NO_TF"] = "1"   # Kaggle preinstalls TensorFlow; it clashes with protobuf"""),
    cell("""import glob, os, zipfile
cands = glob.glob("/kaggle/input/**/trace_finetune_kit.zip", recursive=True) + glob.glob("/content/**/trace_finetune_kit.zip", recursive=True) + glob.glob("trace_finetune_kit.zip")
# Kaggle may auto-extract uploaded zips. Ignore copies inside an attached older notebook output (.../kit/...): they are outdated.
kit_dir = [p for p in glob.glob("/kaggle/input/**/train_lora.py", recursive=True) if "/kit/" not in p]
WORK = "/kaggle/working" if os.path.isdir("/kaggle/working") else "/content"
os.chdir(WORK)
# Refresh scripts and data in place (overwrites old copies) but keep runs/, llama.cpp/ and any finished .gguf from earlier cells.
os.makedirs("kit", exist_ok=True)
if cands:
    zipfile.ZipFile(cands[0]).extractall("kit")
elif kit_dir:
    os.system(f"cp -r {os.path.dirname(kit_dir[0])}/. kit/")
else:
    raise SystemExit("upload trace_finetune_kit.zip first")
os.chdir("kit"); print("kit from:", cands[0] if cands else os.path.dirname(kit_dir[0])); print(os.getcwd(), sorted(os.listdir(".")), os.listdir("data"))
assert "USE_TF" in open("merge_export.py").read(), "old kit picked up - upload the latest trace_finetune_kit.zip as a new dataset version"
"""),
    cell("""# QLoRA: 4-bit NF4 base, LoRA r=16 on all attention + MLP projections, loss on the answer only.
# One training process per GPU (Kaggle T4 x2 -> 2 copies, half the examples each). 1 epoch, examples up to 3072 tokens (604 of 621).
# Effective batch = 8 (grad-accum x GPUs). If you see "CUDA out of memory", change --max-len to 2560.
# Already trained in an earlier version? Attach that version's output (Add Input -> Your Work -> this notebook) and the
# saved adapter is reused instead of training again (~4.5 h saved).
import glob, os, shutil, torch, zipfile
def find_adapter():
    # trained adapter from an attached earlier version: runs/qwen7b/adapter, else the newest checkpoint-N, else trace-qwen-adapter.zip
    cfgs = glob.glob("/kaggle/input/**/adapter_config.json", recursive=True)
    good = [os.path.dirname(c) for c in cfgs if os.path.isfile(os.path.join(os.path.dirname(c), "adapter_model.safetensors"))]
    final = [d for d in good if d.rstrip("/").endswith("runs/qwen7b/adapter")]
    ckpts = sorted((d for d in good if "checkpoint-" in d), key=lambda d: int(d.rsplit("checkpoint-", 1)[1].split("/")[0]))
    if final or ckpts: return (final or ckpts[::-1])[0]
    for z in glob.glob("/kaggle/input/**/trace-qwen-adapter.zip", recursive=True):
        zipfile.ZipFile(z).extractall("/tmp/adapter_zip")
        if os.path.isfile("/tmp/adapter_zip/adapter/adapter_model.safetensors"): return "/tmp/adapter_zip/adapter"
    return None
if not os.path.isfile("runs/qwen7b/adapter/adapter_model.safetensors"):
    src = find_adapter()
    if src:
        shutil.rmtree("runs/qwen7b/adapter", ignore_errors=True); shutil.copytree(src, "runs/qwen7b/adapter"); print("reusing trained adapter from", src)
if os.path.isfile("runs/qwen7b/adapter/adapter_model.safetensors"):
    print("adapter present, skipping training")
elif not torch.cuda.is_available():
    print("No trained adapter in the inputs, and no GPU to train one. What the inputs contain:")
    for root, dirs, files in os.walk("/kaggle/input"):
        depth = root.count("/") - 2
        if depth <= 5: print("  " * depth + os.path.basename(root) + "/", f"({len(files)} files)" if files else "")
    raise SystemExit("Attach the output of the version that TRAINED (the ~4.5-5 h one), or set Accelerator = GPU T4 x2 to train again.")
else:
    n_gpu = max(1, torch.cuda.device_count()); print("GPUs:", n_gpu)
    !torchrun --nproc_per_node {n_gpu} train_lora.py --model Qwen/Qwen2.5-Coder-7B-Instruct --data data --out runs/qwen7b --4bit --epochs 1 --max-len 3072 --grad-accum {8 // n_gpu}
assert os.path.isfile("runs/qwen7b/adapter/adapter_model.safetensors"), "training did not finish - see the error above"
"""),
    cell("""# Quick check (optional): answer one validation prompt with the trained adapter. Never blocks the export below.
import json, os, torch, traceback
try:
    if not torch.cuda.is_available(): raise RuntimeError("no GPU in this session - skipping the quick check (fine)")
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from peft import PeftModel
    tok = AutoTokenizer.from_pretrained("Qwen/Qwen2.5-Coder-7B-Instruct", revision="c03e6d358207e414f1eca0bb1891e29f1db0e242")
    base = AutoModelForCausalLM.from_pretrained("Qwen/Qwen2.5-Coder-7B-Instruct", revision="c03e6d358207e414f1eca0bb1891e29f1db0e242", device_map={"": 0},
        quantization_config=BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_compute_dtype=torch.float16))
    model = PeftModel.from_pretrained(base, "runs/qwen7b/adapter").eval()
    ex = json.loads(open("data/val.jsonl").readline())
    # return_dict=True gives {"input_ids", "attention_mask"} on transformers 4.x and 5.x alike
    enc = tok.apply_chat_template(ex["messages"][:-1], add_generation_prompt=True, return_tensors="pt", return_dict=True)
    enc = {k: v.to(0) for k, v in enc.items()}
    with torch.no_grad(): out = model.generate(**enc, max_new_tokens=900, do_sample=False)
    print(tok.decode(out[0][enc["input_ids"].shape[1]:], skip_special_tokens=True))
    print("--- expected ---"); print(ex["messages"][-1]["content"])
except Exception:
    traceback.print_exc(); print("quick check failed (optional step) - continuing with the export")"""),
    cell("""# Free the GPU from the check above, then merge the adapter into the base model (CPU, float16, needs ~16 GB RAM:
# fine on Kaggle's 30 GB; on Colab use a High-RAM runtime). Ollama no longer loads LoRA adapters, so we ship a merged model.
import gc, torch
for _n in ("model", "base"): globals().pop(_n, None)
gc.collect(); torch.cuda.empty_cache()
import glob
if glob.glob("/kaggle/working/trace-qwen-*.gguf") + glob.glob("trace-qwen-*.gguf"):
    print("GGUF already exported - skipping merge")
else:
    if not os.path.isfile("/tmp/merged/config.json"):
        !USE_TF=0 python merge_export.py --base Qwen/Qwen2.5-Coder-7B-Instruct --adapter runs/qwen7b/adapter --out /tmp/merged
    assert os.path.isfile("/tmp/merged/config.json"), "merge failed - see the error above"
    # base weights are no longer needed (frees ~15 GB of disk for the GGUF conversion)
    import shutil; shutil.rmtree(os.path.expanduser("~/.cache/huggingface/hub/models--Qwen--Qwen2.5-Coder-7B-Instruct"), ignore_errors=True)"""),
    cell("""# Convert to GGUF and quantise to Q4_K_M (~4.7 GB, same size/speed class as Ollama's qwen2.5-coder:7b).
# If llama.cpp's quantize tool cannot be built here, falls back to Q8_0 (~8 GB, converter-only). Big temp files go to /tmp.
import glob, os
def sh(c, check=True):   # like "!cmd" (output shown in the cell) but stops the run on failure
    get_ipython().system(c); rc = get_ipython().user_ns.get("_exit_code", 0)
    if check and rc != 0: raise RuntimeError(f"command failed ({rc}): {c}")
    return rc
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else os.getcwd()
done = glob.glob(f"{OUT}/trace-qwen-*.gguf")
if done:
    print("already exported:", done)
else:
    if not os.path.isdir("llama.cpp"): sh("git clone -q --depth 1 https://github.com/ggml-org/llama.cpp")
    # The converter's requirements pin old transformers/protobuf; install them in their own venv so this notebook's packages stay intact.
    CV = "/tmp/cvenv/bin/python"
    if not os.path.isfile(CV):
        ok = sh("python -m venv /tmp/cvenv", check=False) == 0 or sh("pip -q install virtualenv && python -m virtualenv -q /tmp/cvenv", check=False) == 0
        ok = ok and sh("/tmp/cvenv/bin/pip -q install -r llama.cpp/requirements/requirements-convert_hf_to_gguf.txt", check=False) == 0
        if not ok:   # the converter also runs on the notebook's own packages (it reads Qwen's original tokenizer files)
            print("separate converter environment not available - using the notebook's python"); CV = "python"
    built = sh("cmake -S llama.cpp -B llama.cpp/build -DGGML_CUDA=OFF -DLLAMA_CURL=OFF > /tmp/cmake.log 2>&1 && "
               "cmake --build llama.cpp/build --target llama-quantize -j 4 >> /tmp/cmake.log 2>&1", check=False) == 0
    q = "llama.cpp/build/bin/llama-quantize"
    if built and os.path.isfile(q):
        if not os.path.isfile("/tmp/trace-qwen-f16.gguf"):
            sh(f"USE_TF=0 {CV} llama.cpp/convert_hf_to_gguf.py /tmp/merged --outfile /tmp/trace-qwen-f16.gguf --outtype f16")
        sh("rm -rf /tmp/merged")
        sh(f"{q} /tmp/trace-qwen-f16.gguf {OUT}/trace-qwen-Q4_K_M.gguf Q4_K_M && rm /tmp/trace-qwen-f16.gguf")
    else:
        print("llama-quantize could not be built (see /tmp/cmake.log); writing Q8_0 instead")
        sh(f"USE_TF=0 {CV} llama.cpp/convert_hf_to_gguf.py /tmp/merged --outfile {OUT}/trace-qwen-Q8_0.gguf --outtype q8_0")
        sh("rm -rf /tmp/merged")
import shutil   # backups next to the GGUF (python instead of the zip CLI, which not every image has)
if os.path.isfile("runs/qwen7b/adapter/trace_train_info.json"): shutil.copy("runs/qwen7b/adapter/trace_train_info.json", OUT)
shutil.make_archive(f"{OUT}/trace-qwen-adapter", "zip", "runs/qwen7b", "adapter")
for f in sorted(glob.glob(f"{OUT}/trace-qwen-*") + glob.glob(f"{OUT}/trace_train_info.json")): print(f"{os.path.getsize(f) / 1e9:7.2f} GB  {f}")"""),
    cell("""# Get the files to your PC: trace-qwen-Q4_K_M.gguf (~4.7 GB; or trace-qwen-Q8_0.gguf ~8 GB if the fallback ran), trace_train_info.json, trace-qwen-adapter.zip (backup, ~80 MB).
# Kaggle: click "Save Version" (Quick save) so /kaggle/working is kept, then download from the Output tab.
# Colab: browser downloads of 4.7 GB are unreliable, so copy to Google Drive and download from there.
import glob, os, shutil
OUT = "/kaggle/working" if os.path.isdir("/kaggle/working") else os.getcwd()
files = glob.glob(f"{OUT}/trace-qwen-*.gguf") + [f"{OUT}/trace_train_info.json", f"{OUT}/trace-qwen-adapter.zip"]
if os.path.exists("/var/colab/hostname"):   # real Colab (Kaggle's image also ships the google.colab package, so don't test the import)
    from google.colab import drive
    drive.mount("/content/drive"); os.makedirs("/content/drive/MyDrive/trace_qwen", exist_ok=True)
    for f in files: shutil.copy(f, "/content/drive/MyDrive/trace_qwen/")
    print("copied to Google Drive: MyDrive/trace_qwen/")
else:
    for f in files: print(f"{os.path.getsize(f) / 1e9:6.2f} GB  {os.path.abspath(f)}" if os.path.exists(f) else f"missing: {f}")
    print("Kaggle: right panel -> Output (/kaggle/working) -> file -> Download. Or Save Version with 'Save output for this version' -> Output tab.")"""),
]

def main():
    dist = os.path.join(HERE, "dist"); os.makedirs(dist, exist_ok=True)
    nb = {"cells": NOTEBOOK, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}, "accelerator": "GPU"}, "nbformat": 4, "nbformat_minor": 5}
    nb_path = os.path.join(HERE, "TRACE_finetune.ipynb")
    with open(nb_path, "w", encoding="utf8") as f: json.dump(nb, f, indent=1)
    z = os.path.join(dist, "trace_finetune_kit.zip")
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in ("train_lora.py", "merge_export.py"): zf.write(os.path.join(HERE, f), f)
        zf.write(nb_path, "TRACE_finetune.ipynb")
        for f in ("train.jsonl", "val.jsonl", "stats.json"): zf.write(os.path.join(HERE, "data", f), f"data/{f}")
    print(f"notebook -> {nb_path}\nkit      -> {z} ({os.path.getsize(z) // 1024} KB)")

if __name__ == "__main__": main()
