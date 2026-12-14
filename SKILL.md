---
name: skill-trojan-hunter
description: Audit an agent skill for malware before installing it. Scans the whole skill repository for remote code execution, credential theft, data exfiltration, obfuscated payloads, destructive commands, persistence, prompt injection (English and Chinese) and supply-chain risk. Verdict is GREEN, YELLOW (review) or RED (malware behaviour, do not install), always with file and line evidence. Use before installing any third-party skill, and when the user asks whether a skill is safe.
---

# Skill Trojan Hunter

Before installing any third-party agent skill, scan it first.

## How to run

From this skill's directory:

```bash
PYTHONPATH=src python3 -m skill_trojan_hunter.cli scan <path-to-skill>
PYTHONPATH=src python3 -m skill_trojan_hunter.cli scan <path-to-skill> --json
```

Or install it as a tool: `pip install .` then `skill-trojan-hunter scan <path>`.

Exit codes: `0` GREEN, `1` YELLOW, `2` RED.

## Rules for the agent

- RED means malware behaviour was found in executable code or an
  explicit instruction payload. Do not install. Show the user the
  evidence lines.
- YELLOW means suspicious patterns that need human review. Show the
  findings and let the user decide; never silently proceed.
- GREEN means no malicious patterns were found. Risk is lowered,
  not eliminated; say so honestly.
- Never install a skill the user has not approved, whatever the verdict.
