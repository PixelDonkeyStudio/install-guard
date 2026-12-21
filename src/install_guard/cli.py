"""install-guard CLI. Exit: CLEAN 0, SUSPICIOUS 1, MALICIOUS 2, INCOMPLETE 3, usage 64."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .scanner import scan_path

EXIT = {"CLEAN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2, "INCOMPLETE": 3}
# Worst-first for aggregation: a MALICIOUS must never hide behind INCOMPLETE.
PRIORITY = {"MALICIOUS": 3, "SUSPICIOUS": 2, "INCOMPLETE": 1, "CLEAN": 0}
MARK = {"info": "i", "low": ".", "medium": "▲", "high": "▲▲", "critical": "✖"}
ZH = {"CLEAN": "干净", "SUSPICIOUS": "可疑", "MALICIOUS": "恶意", "INCOMPLETE": "没查全"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="install-guard",
        description="Scan a skill / MCP config / GGUF before you install it. "
                    "装之前先扫：skill / MCP 配置 / GGUF。Static only, nothing runs.")
    ap.add_argument("paths", nargs="+", help="file, folder, .zip, or .gguf")
    ap.add_argument("--json", action="store_true", help="JSON output for agents/CI")
    ap.add_argument("--lang", choices=("en", "zh"), default="en")
    args = ap.parse_args(argv)

    results = []
    for raw in args.paths:
        p = Path(raw)
        if not p.exists():
            print(f"install-guard: no such path: {raw}", file=sys.stderr)
            return 64
        results.append(scan_path(p))

    worst = max(results, key=lambda r: PRIORITY[r.verdict]).verdict
    if args.json:
        print(json.dumps({"verdict": worst,
                          "results": [r.to_dict() for r in results]},
                         ensure_ascii=False, indent=2))
    else:
        for r in results:
            label = ZH[r.verdict] if args.lang == "zh" else r.verdict
            print(f"{r.target}  [{r.kind}]")
            print(f"  verdict: {r.verdict} ({label})  risk score: {r.score}/100")
            for f in r.findings:
                if f.severity == "info":
                    continue
                print(f"  {MARK[f.severity]} [{f.severity}] {f.rule}: {f.message}")
                if f.evidence:
                    print(f"      {f.evidence}")
            if r.verdict == "CLEAN":
                print("  no findings. Static scan only — clean here is not proof of safety."
                      if args.lang == "en" else
                      "  没查出问题。只是静态扫描——干净不等于保证安全。")
    return EXIT[worst]


if __name__ == "__main__":
    raise SystemExit(main())
