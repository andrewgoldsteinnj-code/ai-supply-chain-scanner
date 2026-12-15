import json
import os
import sys

from . import code_scan, config_scan, pickle_scan
from .findings import ORDER, Finding

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
PICKLE_EXT = {".pkl", ".pickle", ".joblib"}
TORCH_EXT = {".pt", ".pth", ".bin", ".ckpt"}
MAX_TEXT = 2_000_000
MAX_BIN = 500_000_000


def _text(path):
    if os.path.getsize(path) > MAX_TEXT:
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def scan_file(path, rel):
    ext = os.path.splitext(path)[1].lower()
    base = os.path.basename(path).lower()
    out = []
    if ext in PICKLE_EXT and os.path.getsize(path) < MAX_BIN:
        out.append(Finding("ASC-003", rel, 1, base))
        with open(path, "rb") as f:
            for rule, what in pickle_scan.scan_bytes(f.read()):
                out.append(Finding(rule, rel, 1, "imports " + what))
    elif ext in TORCH_EXT and os.path.getsize(path) < MAX_BIN:
        import zipfile
        if zipfile.is_zipfile(path):
            for rule, what in pickle_scan.scan_zip(path):
                out.append(Finding(rule, rel, 1, "imports " + what))
            out.append(Finding("ASC-003", rel, 1, base))
        else:
            with open(path, "rb") as f:
                head = f.read(4)
                f.seek(0)
                if head[:1] == b"\x80":  # looks like a raw pickle stream
                    out.append(Finding("ASC-003", rel, 1, base))
                    for rule, what in pickle_scan.scan_bytes(f.read()):
                        out.append(Finding(rule, rel, 1, "imports " + what))
    elif ext == ".py":
        t = _text(path)
        if t is not None:
            out += code_scan.scan_source(rel, t)
    elif ext == ".json" and ("mcp" in base or base == "claude_desktop_config.json"):
        t = _text(path)
        if t is not None:
            out += config_scan.scan_mcp(rel, t)
    elif base.startswith("requirements") and ext == ".txt":
        t = _text(path)
        if t is not None:
            out += config_scan.scan_requirements(rel, t)
    return out


def scan_dir(root):
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            if os.path.islink(p):
                continue
            out += scan_file(p, os.path.relpath(p, root))
    out.sort(key=lambda f: (-ORDER.index(f.severity), f.path, f.line, f.rule))
    return out


def report_text(findings):
    if not findings:
        return "No findings.\n"
    lines = []
    for f in findings:
        lines.append("[%s] %s %s:%d  %s\n    %s\n    Fix: %s" % (f.severity.upper(), f.rule, f.path, f.line, f.title, f.detail, f.fix))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in reversed(ORDER)}
    lines.append("\n" + ", ".join("%d %s" % (n, s) for s, n in counts.items() if n))
    return "\n".join(lines) + "\n"


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="python -m scanner")
    ap.add_argument("path", nargs="?")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-on", choices=ORDER, default="high")
    ap.add_argument("--demo", action="store_true", help="scan a generated sample project")
    a = ap.parse_args(argv)
    if a.demo:
        import tempfile
        from .demo import make_demo
        with tempfile.TemporaryDirectory() as d:
            make_demo(d)
            findings = scan_dir(d)
    elif a.path and os.path.isdir(a.path):
        findings = scan_dir(a.path)
    else:
        ap.error("give a directory or --demo")
    sys.stdout.write(json.dumps([f.as_dict() for f in findings], indent=1) + "\n" if a.json else report_text(findings))
    return 1 if any(ORDER.index(f.severity) >= ORDER.index(a.fail_on) for f in findings) else 0
