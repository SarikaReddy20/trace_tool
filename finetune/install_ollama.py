"""
Registers the fine-tuned (merged) GGUF model with the local Ollama.

    python -m trace_tool.finetune.install_ollama --gguf trace-qwen-Q4_K_M.gguf                     # -> trace-qwen
    python -m trace_tool.finetune.install_ollama --gguf trace-qwen-f16.gguf --quantize q4_K_M      # quantise locally
    python -m trace_tool <repo> --llm ollama --model trace-qwen

The chat template, stop tokens and parameters are copied from the base Ollama model (qwen2.5-coder:7b), so prompts are
formatted exactly like Qwen2.5's chat template used in training. (Current Ollama no longer accepts LoRA adapters,
which is why the adapter is merged first.)
"""
import argparse, os, re, shutil, subprocess, sys  # fixed argument lists, no shell  # nosec B404

MODEL_NAME = re.compile(r"^[A-Za-z0-9][\w.:/-]{0,100}$")   # Ollama model names; also stops a name from being read as a CLI option

def model_name(s):
    if not MODEL_NAME.match(s or ""): raise argparse.ArgumentTypeError(f"invalid Ollama model name: {s!r}")
    return s

def ollama():
    exe = shutil.which("ollama")
    if not exe: sys.exit("ollama not found on PATH (install it from ollama.com)")
    return exe

def main(argv=None):
    ap = argparse.ArgumentParser(prog="trace_tool.finetune.install_ollama")
    ap.add_argument("--gguf", required=True, help="merged model in GGUF format (from the notebook)")
    ap.add_argument("--base", type=model_name, default="qwen2.5-coder:7b", help="Ollama model to copy the chat template from")
    ap.add_argument("--name", type=model_name, default="trace-qwen")
    ap.add_argument("--quantize", choices=["q4_K_M", "q4_K_S", "q5_K_M", "q8_0"], help="only from an f16/f32 GGUF")
    a = ap.parse_args(argv)
    gguf = os.path.abspath(a.gguf)
    if not os.path.isfile(gguf): sys.exit(f"GGUF not found: {gguf}")
    exe = ollama()
    subprocess.run([exe, "pull", a.base], check=True)  # validated model name, no shell  # nosec B603
    base_mf = subprocess.run([exe, "show", a.base, "--modelfile"], check=True, capture_output=True, text=True, encoding="utf8").stdout  # nosec B603
    body = re.sub(r"(?m)^FROM .*$", "", re.sub(r'(?ms)^LICENSE """.*?"""\s*', "", base_mf))
    body = re.sub(r"(?m)^#.*$\n?", "", body).strip()
    mf = os.path.join(os.path.dirname(gguf), f"Modelfile.{a.name}")
    with open(mf, "w", encoding="utf8") as fh:
        fh.write(f"FROM {gguf}\n{body}\nPARAMETER temperature 0\nPARAMETER num_ctx 8192\n")
    subprocess.run([exe, "create", a.name, "-f", mf] + (["--quantize", a.quantize] if a.quantize else []), check=True)  # validated arguments, no shell  # nosec B603
    print(f"\nready: python -m trace_tool <repo> --llm ollama --model {a.name}")

if __name__ == "__main__": main()
