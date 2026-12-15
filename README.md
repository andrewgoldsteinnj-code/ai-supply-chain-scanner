# AI supply-chain scanner

Scans a project folder for risky ways of getting and loading AI models and tools. It reads files and syntax trees. It never loads a model, never unpickles anything and never runs a command from a config, so scanning a hostile folder does not run its code (a test proves it with a pickle that would create a file).

```
python -m scanner PATH                # text report, exit 1 if anything is high or worse
python -m scanner PATH --json
python -m scanner PATH --fail-on critical
python -m scanner --demo              # scan a generated sample project with planted problems
```

## What it checks
| Rule | Severity | What it flags |
|---|---|---|
| ASC-001 | critical | Pickle imports a dangerous function |
| ASC-002 | medium | Pickle imports a name outside the usual model set |
| ASC-003 | low | Model stored in a pickle-based format |
| ASC-010 | high | Unsafe deserialization call |
| ASC-011 | high | torch.load without weights_only=True |
| ASC-012 | high | trust_remote_code=True |
| ASC-013 | medium | Hub model pulled without a pinned revision |
| ASC-014 | high | torch.hub load with trust_repo=True |
| ASC-020 | high | MCP server started from an unpinned package |
| ASC-021 | critical | Credential written in an MCP config |
| ASC-022 | medium | MCP server over plain http |
| ASC-023 | high | MCP server started by piping a download into a shell |
| ASC-030 | low | AI dependency without an exact version |

Pickle files and torch checkpoints are read opcode by opcode with the standard library. The scanner lists what a load would import, and rates os.system, subprocess, eval, exec, open, sockets and a few more as critical. Imports outside a short list of usual model names are medium. Python files are read as syntax trees. MCP files are JSON files with "mcp" in the name and claude_desktop_config.json. Secret values are never printed, only the variable name.

## Known limits
- **Not a full pickle analyzer.** Names built at run time, or pickles that hide an import behind a long chain of memo references, can be missed. A clean result does not mean a file is safe. Treat pickles from outside as unsafe whatever the scanner says.
- **Short lists.** The dangerous and usual import lists are small and made by hand. They are not checked against any threat feed.
- **Code rules are pattern matches.** They see direct calls such as `torch.load(...)`, not calls hidden behind a wrapper or alias.
- **Pinning is checked by form, not by content.** A revision pin is not checked to be a real commit hash, and a pinned version is not checked for known vulnerabilities.
- **No network.** It does not look up whether a hub repo or package exists or is trusted.
- **Only some formats.** Pickle, joblib and torch zip files, Python, MCP JSON and requirements files. No safetensors header checks, no GGUF checks, no Dockerfiles, no notebooks.
- **Demo data is fictional.** The demo pickle would run an echo of a sample string if someone loaded it. It is built in a temp folder and never committed.
- **Not tested against a real corpus.** It was tested on the demo project and unit cases only.

Built with Claude Code, reviewed by Andrew Goldstein.
