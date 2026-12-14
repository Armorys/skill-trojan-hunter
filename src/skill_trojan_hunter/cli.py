"""Command line interface.

  skill-trojan-hunter scan <path> [--json]
  skill-trojan-hunter scan <path> --fail-on yellow|red

Exit code: 0 = GREEN, 1 = YELLOW, 2 = RED (unless --fail-on changes it).
"""
import argparse
import json
import sys

from .scanner import scan

ICON = {"GREEN": "🟢", "YELLOW": "🟡", "RED": "🔴"}
VERDICT_TEXT = {
    "GREEN": "No malicious patterns found. Risk is lowered, not eliminated.",
    "YELLOW": "Suspicious patterns found. Human review required before installing.",
    "RED": "MALICIOUS / HIGH-RISK patterns found. DO NOT INSTALL.",
}


def render_text(result):
    lines = [
        f"{ICON[result['verdict']]} Verdict: {result['verdict']}  "
        f"(risk score {result['risk_score']}, {result['files_scanned']} files scanned)",
        VERDICT_TEXT[result["verdict"]],
    ]
    for f in result["findings"]:
        lines.append(
            f"  [{f['severity'].upper()}] {f['rule']} {f['category']} "
            f"{f['file']}:{f['line']} -- {f['why']}"
        )
        lines.append(f"      evidence: {f['evidence']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="skill-trojan-hunter")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_scan = sub.add_parser("scan", help="scan a skill directory for malicious patterns")
    p_scan.add_argument("path")
    p_scan.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.cmd == "scan":
        result = scan(args.path)
        print(json.dumps(result, indent=2, ensure_ascii=False) if args.json
              else render_text(result))
        return {"GREEN": 0, "YELLOW": 1, "RED": 2}[result["verdict"]]
    return 0


if __name__ == "__main__":
    sys.exit(main())
