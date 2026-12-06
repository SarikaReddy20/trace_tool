"""Remote Git repositories as analysis input: `python -m trace_tool https://github.com/OWASP/NodeGoat` works like a folder.

The repository is shallow-cloned into ~/.trace_tool/repos/<hash>/<name>/ (re-cloned on every analysis so results match
the current remote state) and the analysed commit is recorded with the results.

The clone is untrusted input, so it is fetched defensively:
- https URLs only (no ssh/git/file/ext:: transports: ext:: runs commands, file:// reads local paths); nothing that starts with "-";
- `--depth 1 --single-branch --no-tags`, no submodules; only the https protocol is allowed for anything git fetches;
- `core.symlinks=false`: symlinks are checked out as plain text files, so a repo cannot point TRACE at files outside it;
- no interactive prompts (GIT_TERMINAL_PROMPT=0, GCM_INTERACTIVE=never), a timeout, and a size limit on the checkout;
- credentials embedded in the URL (a user name and token before the host) are used for the clone but never stored or reported.
Cloning never runs code from the repository (hooks and repository config are not transferred by git).
"""
import hashlib, os, re, shutil, stat, subprocess, sys  # only `git` is run, by absolute path, with an argument list  # nosec B404
from urllib.parse import urlsplit, urlunsplit

CACHE = os.path.join(os.path.expanduser("~"), ".trace_tool", "repos")
MAX_BYTES = 1_000_000_000          # refuse checkouts above 1 GB
TIMEOUT = 600
REF = re.compile(r"^[A-Za-z0-9][\w./-]{0,200}$")   # branch / tag names (no leading "-", no spaces, no "..")
# https://github.com/owner/repo/tree/<ref>[/...] and the GitLab /-/tree/<ref> form: clone the repo at that ref
TREE = re.compile(r"^(?P<base>https://[^/]+/[^/]+/[^/]+?)(?:\.git)?/(?:-/)?tree/(?P<ref>[^?#]+?)/?$")

class GitError(Exception): pass

def is_git_url(s):
    """True for anything that looks like a remote repository reference (validated later by `parse`)."""
    s = (s or "").strip()
    return bool(re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I) or re.match(r"^[\w.-]+@[\w.-]+:", s) or s.startswith("ext::"))

def parse(url, ref=None):
    """-> (clone_url, display_url, ref, name). Raises GitError for anything but a plain https repository URL."""
    url = (url or "").strip()
    if not url or url.startswith("-") or re.search(r"\s", url): raise GitError("invalid repository URL")
    m = TREE.match(url)
    if m: url, ref = m.group("base"), ref or m.group("ref")
    u = urlsplit(url)
    if u.scheme != "https": raise GitError("only https:// repository URLs are supported (no ssh, git, file or ext transports)")
    if not u.hostname or not re.match(r"^[A-Za-z0-9.-]+$", u.hostname): raise GitError("invalid host in repository URL")
    if u.query or u.fragment: raise GitError("repository URL must not contain ? or #")
    path = u.path.rstrip("/")
    if path.strip("/").count("/") < 1 or ".." in path or not re.match(r"^[\w./~-]+$", path): raise GitError("invalid repository path in URL")
    if ref is not None and (not REF.match(ref) or ".." in ref): raise GitError(f"invalid branch/tag name: {ref!r}")
    host = u.hostname + (f":{u.port}" if u.port else "")
    display = urlunsplit(("https", host, path, "", ""))                     # credentials stripped
    clone = urlunsplit(("https", u.netloc, path, "", ""))                  # credentials (if any) kept for git only
    name = re.sub(r"\.git$", "", path.rsplit("/", 1)[-1]) or "repo"
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", name).lstrip(".") or "repo"
    return clone, display, ref, name

def _git():
    exe = shutil.which("git")
    if not exe: raise GitError("git is not installed or not on PATH")
    return exe

def _rmtree(path):
    def onerror(func, p, _exc):   # git object files are read-only on Windows
        os.chmod(p, stat.S_IWRITE); func(p)
    if os.path.isdir(path): shutil.rmtree(path, onerror=onerror)

def _size(path):
    n = 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d != ".git"]
        for f in files:
            try: n += os.lstat(os.path.join(root, f)).st_size
            except OSError: pass
    return n

def _run(args, cwd=None, timeout=TIMEOUT):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never", GIT_ASKPASS="", SSH_ASKPASS="")
    try:
        r = subprocess.run([_git()] + args, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf8", errors="replace", timeout=timeout)  # nosec B603
    except subprocess.TimeoutExpired: raise GitError(f"git timed out after {timeout}s")
    if r.returncode != 0:
        msg = (r.stderr or r.stdout).strip().splitlines()
        raise GitError("git failed: " + (msg[-1] if msg else f"exit code {r.returncode}"))
    return r.stdout.strip()

def clone(url, ref=None, cache=None, _protocol="https"):
    """Shallow-clones `url` and returns {"path", "url", "ref", "commit", "name"}. `_protocol` exists only for offline tests."""
    clone_url, display, ref, name = parse(url, ref) if _protocol == "https" else (url, url, ref, os.path.basename(url.rstrip("/")) or "repo")
    root = os.path.join(cache or CACHE, hashlib.sha256(f"{display}#{ref or ''}".encode()).hexdigest()[:16])
    dest = os.path.join(root, name)
    _rmtree(root); os.makedirs(root, exist_ok=True)
    args = ["-c", "core.symlinks=false", "-c", "core.longpaths=true", "-c", "protocol.allow=never", "-c", f"protocol.{_protocol}.allow=always",
            "-c", "core.hooksPath=" + os.devnull, "clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet"]
    if ref: args += ["--branch", ref]
    try:
        _run(args + ["--", clone_url, dest])
        if _size(dest) > MAX_BYTES: raise GitError(f"repository checkout is larger than {MAX_BYTES // 1_000_000} MB")
        commit = _run(["-C", dest, "rev-parse", "HEAD"], timeout=60)
        branch = ref or _run(["-C", dest, "rev-parse", "--abbrev-ref", "HEAD"], timeout=60)
    except GitError:
        _rmtree(root); raise
    return {"path": dest, "url": display, "ref": branch, "commit": commit, "name": name}

def resolve(source, ref=None):
    """A local folder or a Git URL -> (local path, source info or None)."""
    if is_git_url(source):
        info = clone(source, ref); return info["path"], info
    if ref: raise GitError("--ref only applies to Git URLs")
    if not os.path.isdir(source): raise GitError(f"not a folder or an https Git URL: {source}")
    return source, None

if __name__ == "__main__":
    print(clone(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None))
