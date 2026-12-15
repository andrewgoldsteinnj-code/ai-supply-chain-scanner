"""Read pickle opcodes without running them. Reports what a load would import."""
import io
import pickletools
import zipfile

DANGEROUS = {
    ("os", "system"), ("posix", "system"), ("nt", "system"), ("os", "popen"), ("os", "execv"), ("os", "execve"),
    ("subprocess", "Popen"), ("subprocess", "call"), ("subprocess", "run"), ("subprocess", "check_output"),
    ("builtins", "eval"), ("builtins", "exec"), ("builtins", "compile"), ("builtins", "__import__"),
    ("builtins", "open"), ("__builtin__", "eval"), ("__builtin__", "exec"), ("shutil", "rmtree"),
    ("socket", "socket"), ("webbrowser", "open"), ("pty", "spawn"), ("runpy", "run_module"),
}
DANGEROUS_MODULES = {"subprocess", "socket", "ctypes", "pty", "runpy", "urllib", "requests", "http"}
USUAL = {
    ("collections", "OrderedDict"), ("torch._utils", "_rebuild_tensor_v2"), ("torch._utils", "_rebuild_parameter"),
    ("torch", "FloatStorage"), ("torch", "HalfStorage"), ("torch", "LongStorage"), ("torch", "BFloat16Storage"),
    ("torch", "IntStorage"), ("torch", "DoubleStorage"), ("numpy.core.multiarray", "_reconstruct"),
    ("numpy", "ndarray"), ("numpy", "dtype"), ("builtins", "set"), ("builtins", "frozenset"),
}


def globals_in(data):
    """Return [(module, name)] for every import the pickle would do. Stops quietly on a damaged stream."""
    found, strings = [], []
    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            n = op.name
            if n in ("GLOBAL", "INST") and isinstance(arg, str):
                mod, _, name = arg.partition(" ")
                found.append((mod, name))
            elif n == "STACK_GLOBAL" and len(strings) >= 2:
                found.append((strings[-2], strings[-1]))
            elif n in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8") and isinstance(arg, str):
                strings.append(arg)
    except Exception:
        pass
    return found


def classify(pairs):
    out = []
    for mod, name in pairs:
        if (mod, name) in DANGEROUS or mod.split(".")[0] in DANGEROUS_MODULES:
            out.append(("ASC-001", "%s.%s" % (mod, name)))
        elif (mod, name) not in USUAL:
            out.append(("ASC-002", "%s.%s" % (mod, name)))
    return out


def scan_bytes(data):
    return classify(globals_in(data))


def scan_zip(path):
    out = []
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            if info.filename.endswith(".pkl") and info.file_size < 200_000_000:
                out += scan_bytes(z.read(info))
    return out
