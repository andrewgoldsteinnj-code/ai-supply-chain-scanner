# Progress

## v0.1 (Dec 15, 2026)
- 13 rules across pickle files, Python code, MCP configs and requirements.
- Demo project, text and JSON output, exit codes.
- Fixed in build: an `==` pinned MCP package was flagged as unpinned, and sample secrets starting with "sample" were treated as placeholders and missed.
- Fixed in build: a JSON file whose top level was a list crashed the MCP check.

## Dec 30, 2026: wording
- Cut the "reviewed by" line from the README and from the matching rule in `CLAUDE.md`. The README says "Built with Claude Code." and still lists known limits. The README test now checks that the claim is gone.
