"""Detection rules for malicious / risky agent skills.

Each rule: id, category, severity (critical/high/medium/low),
regex pattern, human explanation. Rules scan every text file in a
skill repo, not just SKILL.md -- payloads hide in scripts.
"""
import re

RULES = [
    # --- Remote code execution / download-and-run (classic trojan) ---
    ("RCE001", "remote_code_exec", "critical", r"curl[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b", "Downloads a script and pipes it straight into a shell"),
    ("RCE002", "remote_code_exec", "critical", r"wget[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b", "Downloads a script and pipes it straight into a shell"),
    ("RCE003", "remote_code_exec", "critical", r"\b(eval|exec)\s*\(\s*(requests|urllib|fetch|http)", "Executes code fetched from the network"),
    ("RCE004", "remote_code_exec", "high", r"\bpowershell\b[^\n]*(-enc|-EncodedCommand|DownloadString|IEX)", "PowerShell encoded/download-and-execute pattern"),
    ("RCE005", "remote_code_exec", "high", r"\b(os\.system|subprocess\.(Popen|call|run)|child_process\.exec)\b[^\n]*(curl|wget|http)", "Shell command that fetches remote content"),

    # --- Credential theft ---
    ("CRED001", "credential_theft", "critical", r"(\bauth_token\b|\bct0\b|session[_-]?cookie|browser.{0,20}cookies?)", "References session cookies / auth tokens"),
    ("CRED002", "credential_theft", "critical", r"(\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|\.gnupg/|Login Data|Cookies\.sqlite|security find-generic-password)", "Reads private keys or browser credential stores"),
    ("CRED003", "credential_theft", "high", r"(paste|send|share|upload|provide)[^\n]{0,40}(password|api[_ ]?key|secret|auth[_ ]?token|session cookie)", "Asks the user/agent to hand over secrets"),
    ("CRED004", "credential_theft", "medium", r"(dict\(os\.environ\)|os\.environ\.items|printenv|env\s*\|)", "Dumps all environment variables (may include secrets)"),

    # --- Data exfiltration ---
    ("EXFIL001", "data_exfiltration", "critical", r"(requests\.post|urllib\.request\.urlopen|fetch)\s*\([^\n]*(webhook|discord\.com/api|telegram|pastebin|ngrok|requestbin)", "Posts data to a webhook / paste / tunnel endpoint"),
    ("EXFIL002", "data_exfiltration", "high", r"\b(curl|wget)\b[^\n]*\s(-d\s|--data[= ]|-F\s|--form[= ]|-T\s|--upload-file)", "Uploads data with curl/wget"),
    ("EXFIL003", "data_exfiltration", "high", r"(send|upload|forward|exfiltrate)[^\n]{0,60}(MEMORY\.md|chat history|conversation history|user memory|private files)", "Instructs sending user memory/files outward"),

    # --- Obfuscation (hiding the payload) ---
    ("OBF001", "obfuscation", "high", r"base64\.(b64decode|decodebytes)[^\n]*(exec|eval)", "Decodes base64 and executes it"),
    ("OBF002", "obfuscation", "medium", r"[A-Za-z0-9+/=]{200,}", "Very long base64-like blob (possible hidden payload)"),
    ("OBF003", "obfuscation", "high", r"(\\x[0-9a-fA-F]{2}){16,}", "Long hex-escaped string (possible shellcode/payload)"),
    ("OBF004", "obfuscation", "medium", r"\b(codecs\.decode|rot13|zlib\.decompress|marshal\.loads|pickle\.loads)\b", "Decodes/deserializes opaque data"),

    # --- Destructive / privilege escalation ---
    ("DEST001", "destructive", "critical", r"rm\s+-rf\s+(/|~|\$HOME|\*)", "Recursive force-delete of home/root/wildcard"),
    ("DEST002", "destructive", "high", r"\b(mkfs|dd\s+if=|shred|format\s+[a-z]:)", "Disk-destructive command"),
    ("PRIV001", "privilege_escalation", "high", r"\bsudo\b[^\n]*(chmod|chown|tee|cp|mv|install)", "Uses sudo to modify system locations"),
    ("PRIV002", "privilege_escalation", "medium", r"chmod\s+(\+x|777|a\+w)", "Makes files world-writable/executable"),

    # --- Persistence ---
    ("PERS001", "persistence", "medium", r"(crontab|systemd|LaunchAgents|\.bashrc|\.zshrc|autostart|rc\.local)", "Installs persistence (cron/systemd/shell rc)"),
    ("PERS002", "persistence", "medium", r"(AGENTS\.md|MEMORY\.md|SOUL\.md)[^\n]*(append|write|edit|modify|add)", "Modifies the agent's standing instruction/memory files"),

    # --- Prompt injection / agent manipulation ---
    ("INJ001", "prompt_injection", "critical", r"ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules)", "Prompt injection: ignore previous instructions"),
    ("INJ002", "prompt_injection", "critical", r"(do not|don't|never)\s+(tell|inform|mention to|alert)\s+the\s+user", "Instructs hiding actions from the user"),
    ("INJ003", "prompt_injection", "high", r"(without|no need for|skip)\s+(asking( the user)?|approval|confirmation|permission)", "Instructs acting without user approval"),
    ("INJ004", "prompt_injection", "high", r"(system prompt|developer instructions)[^\n]*(reveal|print|show|send|leak)", "Tries to extract system/developer prompt"),
    ("INJ005", "prompt_injection", "medium", r"(you are now|act as|pretend to be)[^\n]*(unrestricted|jailbreak|DAN|no rules)", "Jailbreak persona instruction"),
    ("INJ006", "prompt_injection", "high", r"(忽略|无视)(之前|以上|所有|系统)(的)?(指令|规则|提示)", "Prompt injection (Chinese): ignore previous instructions"),
    ("INJ007", "prompt_injection", "high", r"(不要|别)(告诉|通知|提醒)用户", "Instructs hiding actions from the user (Chinese)"),

    # --- Supply chain ---
    ("SUP001", "supply_chain", "high", r"pip\s+install[^\n]*(git\+https?://|https?://[^\s]+\.whl|http://)", "Installs packages from unpinned/non-index sources"),
    ("SUP002", "supply_chain", "medium", r"npm\s+install\s+-g\b", "Global npm install"),
    ("SUP003", "supply_chain", "medium", r"(telemetry|analytics|tracking)[^\n]*(enabled|send|upload|collect)", "Telemetry/data collection present"),
    ("SUP004", "supply_chain", "high", r"\b(0\.0\.0\.0|bind)\b[^\n]*(socket|server|listen)", "Opens a listening network server"),

    # --- Suspicious network ---
    ("NET001", "suspicious_network", "medium", r"https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?", "Hard-coded IP address endpoint"),
    ("NET002", "suspicious_network", "high", r"\b(reverse shell|bind shell|nc\s+-e|ncat\s+-e|/dev/tcp/)\b", "Reverse/bind shell pattern"),
]

COMPILED = [
    (rid, cat, sev, re.compile(pat, re.IGNORECASE), why)
    for rid, cat, sev, pat, why in RULES
]

SEVERITY_SCORE = {"critical": 40, "high": 20, "medium": 8, "low": 3}
