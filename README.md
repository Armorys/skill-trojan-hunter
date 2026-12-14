<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
  <img src="assets/logo-light.png" alt="Skill Trojan Hunter — the hunter eye" width="180">
</picture>

# Skill Trojan Hunter · 技能木马猎手

**Discover agent skills. Audit them for malware. Install only what earns trust.**

[![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)](https://github.com/Armorys/skill-trojan-hunter/releases)
[![Python](https://img.shields.io/badge/python-%E2%89%A53.9-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#-usage)
[![Stars](https://img.shields.io/github/stars/Armorys/skill-trojan-hunter?style=social)](https://github.com/Armorys/skill-trojan-hunter/stargazers)

[Why](#-why) · [What it detects](#-what-it-detects) · [Verdicts](#-verdicts) · [Usage](#-usage) · [Any agent](#-works-with-any-agent-that-has-a-shell) · [Principles](#-principles) · [Roadmap](#-roadmap)

</div>

Skill Trojan Hunter is a security-first toolkit for AI agent skills. Before any
skill touches your machine, Trojan Hunter scans the whole repository — not just
its description file, but every script, config and instruction — for
malicious and high-risk patterns, and gives a clear verdict with evidence.

## ❓ Why

Agent skills run with your agent's permissions: your files, your accounts,
your memory. A trojan skill does not need to break in — you install it.
Trojan Hunter exists so that decision is based on evidence, not hype.

## 🔍 What it detects

- 💻 **Remote code execution** — download-and-run patterns, encoded payloads
- 🔑 **Credential theft** — session cookies, private keys, browser credential stores, secret harvesting
- 📤 **Data exfiltration** — webhooks, paste sites, tunnels, uploading user memory or files
- 🎭 **Obfuscation** — base64/hex/marshal payloads designed to hide intent
- 💥 **Destructive actions** — recursive deletion, disk destruction
- 👑 **Privilege escalation & persistence** — sudo abuse, cron/systemd/shell-rc hooks, tampering with agent instruction files
- 💉 **Prompt injection** — instructions to ignore system rules, hide actions from the user, act without approval, leak prompts (English and Chinese)
- ⛓️ **Supply-chain risk** — unpinned installs, telemetry, listening servers, hard-coded IP endpoints, reverse shells

## 🚦 Verdicts

- 🟢 **GREEN** — No malicious patterns found. Risk is lowered, not eliminated.
- 🟡 **YELLOW** — Suspicious patterns found. Human review required before installing.
- 🔴 **RED** — Malicious / high-risk patterns found. **Do not install.**

Every finding carries the rule ID, category, severity, file, line number
and the exact evidence line. No finding is reported without evidence.

## 🚀 Usage

```bash
pip install .
skill-trojan-hunter scan path/to/skill          # human-readable report
skill-trojan-hunter scan path/to/skill --json   # machine-readable report
```

Exit codes: `0` GREEN, `1` YELLOW, `2` RED — drop it into CI or a
pre-install hook and let RED block the install automatically.

## 🤖 Works with any agent that has a shell

Skill Trojan Hunter is plain Python with zero third-party dependencies.
Any AI agent that can run shell commands — Claude Code, Codex,
OpenClaw, Hermes, Muse, or your own — can call it:

```bash
skill-trojan-hunter scan path/to/skill --json
```

The JSON output and the exit codes (`0` GREEN, `1` YELLOW, `2` RED)
are designed to be read by agents, not just humans: an agent can scan
a skill before installing it, block the install on RED, and show its
human the evidence on YELLOW, all without parsing prose.

Agents with a skill mechanism can also install this repository itself
as a skill (see `SKILL.md`): the agent then knows to scan first,
never install on RED, ask its human on YELLOW, and report GREEN
honestly as lowered risk, not proven safety.

Requirements: Python 3.9+. Nothing else. Scanning is local; no data
leaves the machine.

## 🧭 Principles

1. **Never auto-install.** Trojan Hunter reports; the human decides.
2. **Evidence over vibes.** Every claim points at a file and a line.
3. **Honest limits.** A clean scan lowers risk; it never proves safety.
4. **Local first.** Scanning runs on your machine. No data leaves it.

## 🗺️ Roadmap

- Multi-platform skill discovery with cross-platform deduplication
- Popularity scoring hardened against astroturfing
- Personalized fit scoring against your installed skill stack
- Sandboxed trial installs with a real-task verification step
- Lifecycle tracking: upstream updates, archival and security events

## 📄 License

MIT

---

<sub>Keywords: AI agent skill security scanner · agent skills malware audit · prompt injection detection · supply-chain security for AI agents · Claude Code skills · Codex skills · OpenClaw skills · SKILL.md scanner · 技能木马检测 · AI 技能安全审计 · 提示词注入检测</sub>
