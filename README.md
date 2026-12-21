# install-guard

English | [简体中文](README.zh-CN.md)

**Scan before you install. A skill, an MCP config, a GGUF — check it before your agent runs it.**

![install-guard — terminal](assets/demo.svg)

```bash
PYTHONPATH=src python -m install_guard path/to/skill-folder
PYTHONPATH=src python -m install_guard mcp.json model.gguf package.zip --json
PYTHONPATH=src python -m install_guard some-skill --lang zh
```

One command. Zero dependencies, Python 3.10+. Static only: nothing is
executed, extracted to disk, or fetched. Zip entries are read in memory.
GGUF weights are never loaded — only the header and tensor table are parsed.

## What it checks

- **Skill packages** (folder, `.zip`, or a lone `SKILL.md`): download-and-run
  commands, pipe-to-shell, hidden-instruction and auto-approve phrasing aimed
  at agents, credential paths, exfiltration URLs, sudo / chmod 777,
  unrestricted tool access (`Bash(*)`), install hooks, persistence,
  history wiping, invisible/bidi unicode, bundled binaries, shipped `.env`,
  symlinks, and zip path traversal.
- **MCP configs** (`mcp.json`): shell-wrapper launches, remote servers (your
  data leaves the machine), plaintext secrets in `env` (redacted in output,
  never printed), on-demand remote packages (`npx -y`, `uvx`), broad
  filesystem exposure.
- **GGUF models**: `tokenizer.chat_template` injection plus payload bytes
  hidden after the last tensor. Reuses our gguf-guard parser and rules.
- **Ollama Modelfiles** and plain text/templates get the same text rules.

## Verdicts and exit codes

| Verdict | Meaning | Exit |
|---|---|---|
| `CLEAN` | No findings | 0 |
| `SUSPICIOUS` | Medium/high findings — read the evidence | 1 |
| `MALICIOUS` | Critical findings (download-exec, exfiltration, traversal…) | 2 |
| `INCOMPLETE` | Could not fully verify (oversize, unreadable, bad format) | 3 |

Usage errors exit `64`. Multiple targets: the worst verdict wins, and a
`MALICIOUS` never hides behind an `INCOMPLETE`. `--json` for agents and CI,
`--lang zh` for Chinese verdict labels.

## Honest limits

Static scan only. **Clean here is not proof of safety** — obfuscated or
runtime-fetched payloads can slip past any static rule set. The opposite
also happens: security documentation that *describes* attacks (our own
scan-gguf skill included) will flag, because the words are the same. Read
the evidence lines; that is what they are for. We measured this on our own
six skills plus synthetic bad samples: 14 tests, all passing.

By PixelDonkeyStudio. Measured, not estimated. MIT licensed.
