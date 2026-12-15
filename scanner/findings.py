from dataclasses import dataclass, asdict

ORDER = ["info", "low", "medium", "high", "critical"]

RULES = {
    "ASC-001": ("critical", "Pickle imports a dangerous function", "Loading this file can run code. Do not load it. Get the weights as safetensors."),
    "ASC-002": ("medium", "Pickle imports a name outside the usual model set", "Check what it imports before loading. Prefer safetensors."),
    "ASC-003": ("low", "Model stored in a pickle-based format", "Pickle formats can run code on load. Prefer safetensors or GGUF."),
    "ASC-010": ("high", "Unsafe deserialization call", "Pickle-style loading runs code from the file. Load only data you made, or use a safe format."),
    "ASC-011": ("high", "torch.load without weights_only=True", "Pass weights_only=True, or load safetensors."),
    "ASC-012": ("high", "trust_remote_code=True", "This runs code from the model repo. Pin a revision you reviewed, or avoid it."),
    "ASC-013": ("medium", "Hub model pulled without a pinned revision", "Pass revision=<commit hash> so a later push to the repo cannot change what you load."),
    "ASC-014": ("high", "torch.hub load with trust_repo=True", "This runs code from a repo. Pin a commit and review it."),
    "ASC-020": ("high", "MCP server started from an unpinned package", "Pin an exact version, such as pkg@1.2.3, so an update cannot change what runs."),
    "ASC-021": ("critical", "Credential written in an MCP config", "Move it to an environment reference or a secret store. Rotate it, since it is in a file."),
    "ASC-022": ("medium", "MCP server over plain http", "Use https, or keep it on localhost."),
    "ASC-023": ("high", "MCP server started by piping a download into a shell", "Install a pinned, reviewed package instead."),
    "ASC-030": ("low", "AI dependency without an exact version", "Pin with == so builds are repeatable and a bad release cannot slip in."),
}


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int
    detail: str

    @property
    def severity(self):
        return RULES[self.rule][0]

    @property
    def title(self):
        return RULES[self.rule][1]

    @property
    def fix(self):
        return RULES[self.rule][2]

    def as_dict(self):
        d = asdict(self)
        d.update(severity=self.severity, title=self.title, fix=self.fix)
        return d
