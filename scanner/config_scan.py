"""MCP config files and requirements files."""
import json
import re

from .findings import Finding

SECRET_KEY = re.compile(r"(token|key|secret|password|passwd|pat)$", re.I)
PLACEHOLDER = re.compile(r"^(\$|\$\{|<|your[_-]|xxx|changeme)", re.I)
AI_PKGS = {"torch", "transformers", "langchain", "langchain-core", "langchain-community", "openai", "anthropic",
           "llama-index", "mcp", "tensorflow", "diffusers", "sentence-transformers", "huggingface-hub", "vllm", "accelerate"}
RUNNERS = {"npx", "uvx", "pipx", "bunx", "dlx"}


def line_of(text, needle, after=None):
    start = text.find(after) if after else 0
    i = text.find(needle, max(start, 0))
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _pinned(spec):
    """True if the package spec names an exact version: pkg==1.2.3 or pkg@1.2.3 (not latest)."""
    m = re.match(r"^[^=@]+==\s*(\S+)$", spec)
    if m:
        return True
    m = re.match(r"^@?[^@]+@(\S+)$", spec)
    return bool(m) and m.group(1) not in ("latest", "next", "*")


def scan_mcp(path, text):
    try:
        cfg = json.loads(text)
    except ValueError:
        return []
    if not isinstance(cfg, dict):
        return []
    servers = cfg.get("mcpServers") or cfg.get("servers") or {}
    if not isinstance(servers, dict):
        return []
    out = []
    for name, s in servers.items():
        if not isinstance(s, dict):
            continue
        ln = line_of(text, json.dumps(name))
        cmd, args = str(s.get("command", "")), [str(a) for a in s.get("args", [])]
        if cmd.rsplit("/", 1)[-1] in RUNNERS:
            pkg = next((a for a in args if not a.startswith("-")), None)
            if pkg and not _pinned(pkg):
                out.append(Finding("ASC-020", path, ln, "server %r runs %s" % (name, pkg)))
        joined = " ".join([cmd] + args)
        if re.search(r"(curl|wget)\b.*\|\s*(ba)?sh", joined):
            out.append(Finding("ASC-023", path, ln, "server %r" % name))
        url = str(s.get("url", ""))
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)", url):
            out.append(Finding("ASC-022", path, ln, "server %r" % name))
        for k, v in (s.get("env") or {}).items():
            if SECRET_KEY.search(k) and isinstance(v, str) and len(v) >= 8 and not PLACEHOLDER.match(v):
                out.append(Finding("ASC-021", path, line_of(text, json.dumps(k), json.dumps(name)), "server %r, variable %s (value not shown)" % (name, k)))
    return out


def scan_requirements(path, text):
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)$", line)
        if m and m.group(1).lower().replace("_", "-") in AI_PKGS and not re.match(r"^==\s*\S+", m.group(3)):
            out.append(Finding("ASC-030", path, i, line))
    return out
