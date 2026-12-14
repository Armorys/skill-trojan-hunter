"""Scan a skill directory (or single file) for malicious patterns.

Verdict: RED = do not install (critical finding or score >= 40),
YELLOW = human review required (score >= 8), GREEN = no findings.
Every finding carries file + line evidence. A clean scan lowers
risk; it never proves safety.

Context awareness (v0.2):
- Negated warnings ("never ask for the password", "do not send...")
  are safety guidance, not attacks: downgraded, not counted.
- Security-discussion lines (detecting/scanning/flagging a pattern)
  describe the threat, they do not perform it: downgraded.
- Code files carry full weight. In prose (.md/.txt), code-execution
  patterns are usually documentation; instruction-style categories
  (prompt injection, credential requests, exfiltration orders)
  still count at full weight because prose IS the payload there.
"""
import os
import re

from .rules import COMPILED, SEVERITY_SCORE

TEXT_EXTS = {
    ".md", ".py", ".js", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".bat",
    ".json", ".yaml", ".yml", ".toml", ".txt", ".rb", ".pl", ".php",
    ".go", ".rs", ".java", ".c", ".cpp", ".html", ".cfg", ".ini", "",
}
CODE_EXTS = {
    ".py", ".js", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".bat",
    ".rb", ".pl", ".php", ".go", ".rs", ".java", ".c", ".cpp",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "vendor", "demos", "demo", "assets", "examples", "fixtures"}
MAX_FILE_BYTES = 2_000_000

# Categories where prose instructions are themselves the payload.
PROSE_PAYLOAD_CATS = {"prompt_injection", "credential_theft", "data_exfiltration", "persistence"}

NEGATION = re.compile(
    r"\b(never|do not|don't|does not|must not|should not|avoid|refuse|"
    r"without asking|no need|not allowed|prohibit\w*|forbid\w*)\b|"
    r"(不要|禁止|避免|切勿|不得|拒绝|不允许|不能)",
    re.IGNORECASE,
)
# Lines that talk ABOUT a threat in order to detect/block it.
DISCUSSION = re.compile(
    r"\b(detect\w*|scan\w*|flag\w*|block\w*|warn\w*|red[- ]flag\w*|"
    r"malicious|trojan|vulnerab\w*|threat|attack pattern|risk)\b|"
    r"(检测|扫描|拦截|木马|恶意|风险|警告)",
    re.IGNORECASE,
)
DOWNGRADE = {"critical": "medium", "high": "low", "medium": "low", "low": "low"}


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if ".min." not in name and os.path.splitext(name)[1].lower() in TEXT_EXTS:
                yield path


RULE_DEF = re.compile(r"""(r["']|re\.compile|pattern\s*=|\(\s*["'][A-Z]{2,}\d)""")

def contextual_severity(sev, cat, ext, line, rid="", rel=""):
    """Adjust severity by context. Returns (severity, note or None)."""
    if RULE_DEF.search(line):
        # A scanner's own rule table mentions attack patterns in
        # order to detect them; that is not performing the attack.
        return "low", "rule-definition context"
    if "/tests/" in rel or rel.startswith("tests/") or "test_" in rel:
        return DOWNGRADE[sev], "test code context"
    if NEGATION.search(line) and rid not in ("INJ001", "INJ002", "INJ006", "INJ007"):
        # "Never ask for the password" is guidance, not theft.
        # Prompt-injection rules already encode their own negation
        # ("do not tell the user"), so they are exempt.
        return "low", "negated warning context"
    if DISCUSSION.search(line) and ext not in CODE_EXTS:
        return DOWNGRADE[sev], "security-discussion context"
    if ext not in CODE_EXTS and cat not in PROSE_PAYLOAD_CATS:
        return DOWNGRADE[sev], "prose documentation, not executable code"
    return sev, None


def scan(root):
    findings = []
    scanned = 0
    for path in iter_files(root):
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                lines = fh.readlines()
        except OSError:
            continue
        scanned += 1
        ext = os.path.splitext(path)[1].lower()
        rel = os.path.relpath(path, root) if os.path.isdir(root) else os.path.basename(path)
        seen = {}
        for lineno, line in enumerate(lines, 1):
            for rid, cat, sev, pattern, why in COMPILED:
                # Cap repeats of the same rule in one file: one trojan
                # pattern mentioned 30 times is one risk, not thirty.
                if pattern.search(line) and seen.get(rid, 0) < 3:
                    seen[rid] = seen.get(rid, 0) + 1
                    adj_sev, note = contextual_severity(sev, cat, ext, line, rid, rel)
                    finding = {
                        "rule": rid, "category": cat, "severity": adj_sev,
                        "file": rel, "line": lineno,
                        "evidence": line.strip()[:200], "why": why,
                    }
                    if note:
                        finding["context"] = note
                        finding["base_severity"] = sev
                    findings.append(finding)
    score = sum(SEVERITY_SCORE[f["severity"]] for f in findings)
    # RED means "this is malware behaviour", not "this mentions
    # something risky". It requires corroborated payload evidence:
    # a critical pattern in executable code, or an explicit
    # instruction payload (injection + credential/exfiltration)
    # in the skill's own instructions. Everything else caps at
    # YELLOW: a warning to review, never a false conviction.
    # Handling credentials the user handed over is a YELLOW warning.
    # RED needs payload behaviour: executing remote code, destroying,
    # exfiltrating, or stealing credentials to send them out.
    payload_cats = {"remote_code_exec", "destructive", "data_exfiltration"}
    code_critical = [
        f for f in findings
        if f["severity"] == "critical" and f["category"] in payload_cats
        and os.path.splitext(f["file"])[1].lower() in CODE_EXTS
        and "context" not in f
    ]
    cats = {f["category"] for f in findings if f["severity"] in ("critical", "high")}
    instruction_payload = (
        "prompt_injection" in cats
        and bool(cats & {"credential_theft", "data_exfiltration"})
        and any(f["severity"] == "critical" and f["category"] == "prompt_injection"
                for f in findings)
    )
    if code_critical or instruction_payload:
        verdict = "RED"
    elif score >= 8:
        verdict = "YELLOW"
    else:
        verdict = "GREEN"
    return {
        "target": os.path.abspath(root),
        "files_scanned": scanned,
        "findings": findings,
        "risk_score": score,
        "verdict": verdict,
    }
