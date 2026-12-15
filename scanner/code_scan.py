"""Find risky AI loading patterns in Python files by reading the syntax tree."""
import ast

from .findings import Finding

UNSAFE_LOADERS = {"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "dill.load", "dill.loads",
                  "cloudpickle.load", "cloudpickle.loads", "joblib.load", "shelve.open", "marshal.load", "marshal.loads"}
HUB_CALLS = {"from_pretrained", "snapshot_download", "hf_hub_download"}


def _name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _kw(call, name):
    return next((k for k in call.keywords if k.arg == name), None)


def _true(kw):
    return kw is not None and isinstance(kw.value, ast.Constant) and kw.value.value is True


def _is_hub_name(call):
    if not call.args or not isinstance(call.args[0], ast.Constant) or not isinstance(call.args[0].value, str):
        return False
    s = call.args[0].value
    return not (s.startswith((".", "/", "~")) or "\\" in s)


def scan_source(path, text):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _name(node.func)
        last = name.rsplit(".", 1)[-1]
        if name in UNSAFE_LOADERS:
            out.append(Finding("ASC-010", path, node.lineno, name))
        if name == "torch.load" and not _true(_kw(node, "weights_only")):
            out.append(Finding("ASC-011", path, node.lineno, "torch.load"))
        if _true(_kw(node, "allow_dangerous_deserialization")):
            out.append(Finding("ASC-010", path, node.lineno, "allow_dangerous_deserialization=True"))
        if _true(_kw(node, "trust_remote_code")):
            out.append(Finding("ASC-012", path, node.lineno, last))
        if name == "torch.hub.load" and _true(_kw(node, "trust_repo")):
            out.append(Finding("ASC-014", path, node.lineno, name))
        if last in HUB_CALLS and _is_hub_name(node) and _kw(node, "revision") is None:
            out.append(Finding("ASC-013", path, node.lineno, "%s(%r)" % (last, node.args[0].value)))
    return out
