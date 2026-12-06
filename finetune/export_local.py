"""
Builds the fine-tuned Ollama model on this PC from the trained LoRA adapter alone (~160 MB from Kaggle), without
downloading the 15 GB base weights: the adapter is merged into the qwen2.5-coder:7b GGUF that Ollama already has.

    python -m trace_tool.finetune.export_local --adapter path\\to\\adapter          # folder with adapter_config.json
    python -m trace_tool.finetune.export_local --adapter trace-qwen-adapter.zip     # or the zip from the notebook

Steps: adapter -> LoRA GGUF (llama.cpp convert_lora_to_gguf.py, needs only the base *config* from Hugging Face)
       -> llama-export-lora onto Ollama's base GGUF (dequantised, output F16) -> llama-quantize Q4_K_M -> ollama create.
Uses ~/.trace_tool/llama.cpp (built here with CMake if needed) and the ~/.trace_tool/ftvenv Python for the converter.
Note: the base here is Ollama's Q4_K_M weights (training used NF4 of the same model), so the merged weights are
re-quantised once; quality impact is small but should be mentioned in the report.
"""
import argparse, glob, os, re, shutil, subprocess, sys, tempfile, zipfile  # fixed argument lists, no shell  # nosec B404
from . import install_ollama

HF_ID = re.compile(r"^[\w.-]+/[\w.-]+$")

def hf_id(s):
    if not HF_ID.match(s or ""): raise argparse.ArgumentTypeError(f"invalid Hugging Face model id: {s!r}")
    return s

HOME = os.path.join(os.path.expanduser("~"), ".trace_tool")
LLAMA = os.path.join(HOME, "llama.cpp")

def run(cmd, **kw):
    cmd = [str(c) for c in cmd]
    if not os.path.isabs(cmd[0]):
        exe = shutil.which(cmd[0])
        if not exe: sys.exit(f"{cmd[0]} not found on PATH")
        cmd[0] = exe
    print(">", " ".join(f'"{c}"' if " " in c else c for c in cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)  # absolute executable, argument list, no shell  # nosec B603

def tool(name):
    for p in (f"build/bin/Release/{name}.exe", f"build/bin/{name}.exe", f"build/bin/{name}"):
        if os.path.isfile(os.path.join(LLAMA, p)): return os.path.join(LLAMA, p)
    return None

def ensure_llama():
    if not os.path.isdir(LLAMA): run(["git", "clone", "-q", "--depth", "1", "https://github.com/ggml-org/llama.cpp", LLAMA])
    if not (tool("llama-export-lora") and tool("llama-quantize")):
        run(["cmake", "-S", LLAMA, "-B", os.path.join(LLAMA, "build"), "-DGGML_CUDA=OFF", "-DLLAMA_CURL=OFF", "-DLLAMA_BUILD_TESTS=OFF", "-DLLAMA_BUILD_EXAMPLES=OFF"])
        run(["cmake", "--build", os.path.join(LLAMA, "build"), "--config", "Release", "--target", "llama-export-lora", "llama-quantize", "-j", "8"])
    return tool("llama-export-lora"), tool("llama-quantize")

def converter_python():
    for p in (os.path.join(HOME, "ftvenv", "Scripts", "python.exe"), os.path.join(HOME, "ftvenv", "bin", "python")):
        if os.path.isfile(p): return p
    return sys.executable

def converter_env(py, tmp):
    """The converter imports sentencepiece at module level although Qwen does not use it; if it cannot load
    (e.g. blocked by Windows Smart App Control), provide a stub so the import succeeds."""
    env = dict(os.environ, PYTHONIOENCODING="utf8", USE_TF="0")
    if subprocess.run([py, "-c", "import sentencepiece"], capture_output=True).returncode != 0:  # absolute interpreter path  # nosec B603
        stub = os.path.join(tmp, "spstub", "sentencepiece"); os.makedirs(stub, exist_ok=True)
        with open(os.path.join(stub, "__init__.py"), "w") as fh: fh.write("class SentencePieceProcessor:\n    def __init__(self, *a, **k): raise RuntimeError('sentencepiece unavailable')\n")
        env["PYTHONPATH"] = os.path.dirname(stub) + os.pathsep + env.get("PYTHONPATH", "")
    return env

def find_adapter(path, tmp):
    if path.lower().endswith(".zip"):
        dest = os.path.realpath(os.path.join(tmp, "adapter_zip"))
        with zipfile.ZipFile(path) as z:
            for m in z.namelist():   # refuse entries that would land outside the extraction folder (zip slip)
                if not os.path.realpath(os.path.join(dest, m)).startswith(dest + os.sep): sys.exit(f"unsafe path in zip: {m}")
            z.extractall(dest)
        path = dest
    hits = sorted(glob.glob(os.path.join(path, "**", "adapter_config.json"), recursive=True), key=lambda p: ("checkpoint" in p, p))
    if not hits: sys.exit(f"no adapter_config.json under {path}")
    d = os.path.dirname(hits[0])
    if not glob.glob(os.path.join(d, "adapter_model.*")): sys.exit(f"{d} has adapter_config.json but no adapter_model.safetensors")
    return d

def ollama_blob(model):
    exe = install_ollama.ollama()
    subprocess.run([exe, "pull", model], check=True)  # validated model name, no shell  # nosec B603
    mf = subprocess.run([exe, "show", model, "--modelfile"], check=True, capture_output=True, text=True, encoding="utf8").stdout  # nosec B603
    m = re.search(r"(?m)^FROM\s+(.+)$", mf)
    if not m or not os.path.isfile(m.group(1).strip()): sys.exit(f"could not locate the GGUF file of {model} (FROM line: {m.group(1) if m else None})")
    return m.group(1).strip()

def main(argv=None):
    ap = argparse.ArgumentParser(prog="trace_tool.finetune.export_local")
    ap.add_argument("--adapter", required=True, help="adapter folder (adapter_config.json + adapter_model.safetensors) or trace-qwen-adapter.zip")
    ap.add_argument("--base-ollama", type=install_ollama.model_name, default="qwen2.5-coder:7b"); ap.add_argument("--base-hf", type=hf_id, default="Qwen/Qwen2.5-Coder-7B-Instruct")
    ap.add_argument("--name", type=install_ollama.model_name, default="trace-qwen"); ap.add_argument("--out", default=os.path.join(HOME, "export"))
    ap.add_argument("--keep-f16", action="store_true")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True); tmp = tempfile.mkdtemp(prefix="trace_export_", dir=a.out)
    try:
        adapter = find_adapter(os.path.abspath(a.adapter), tmp); print("adapter:", adapter)
        export_lora, quantize = ensure_llama()
        py = converter_python(); env = converter_env(py, tmp)
        lora = os.path.join(tmp, "lora-f16.gguf")
        run([py, os.path.join(LLAMA, "convert_lora_to_gguf.py"), adapter, "--base-model-id", a.base_hf, "--outfile", lora, "--outtype", "f16"], env=env)
        base = ollama_blob(a.base_ollama); print("base GGUF:", base)
        f16 = os.path.join(a.out, f"{a.name}-f16.gguf")
        run([export_lora, "-m", base, "--lora", lora, "-o", f16])
        final = os.path.join(a.out, f"{a.name}-Q4_K_M.gguf")
        run([quantize, f16, final, "Q4_K_M"])
        if not a.keep_f16: os.remove(f16)
        print(f"\nexported {final} ({os.path.getsize(final) / 1e9:.2f} GB)")
        install_ollama.main(["--gguf", final, "--base", a.base_ollama, "--name", a.name])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__": main()
