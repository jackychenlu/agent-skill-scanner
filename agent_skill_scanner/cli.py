"""Command-line interface for agent-skill-scanner."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import SEVERITY_ORDER, SkillReport, scan_path

FAIL_LEVELS = ("low", "medium", "high")


def _render_text(reports: list[SkillReport]) -> str:
    lines: list[str] = []
    lines.append(f"agent-skill-scanner {__version__} — 掃描 {len(reports)} 個 skill")
    lines.append("")
    lines.append("總覽 (summary):")
    for r in reports:
        lines.append(
            f"  {r.name:<32} 風險分數 {r.score:>3}/100  等級 {r.level:<8} "
            f"發現 {len(r.findings)} 項"
        )
    for r in reports:
        lines.append("")
        lines.append(f"== {r.name}  ({r.path}) ==")
        lines.append(f"風險分數 score: {r.score}/100   等級 level: {r.level}")
        if not r.findings:
            lines.append("  無發現 (no findings)")
        for f in r.findings:
            loc = f.file if f.line is None else f"{f.file}:{f.line}"
            lines.append(f"  [{f.severity.upper():<8}] {f.rule_id}  {loc}")
            lines.append(f"      {f.message}")
            if f.snippet:
                lines.append(f"      > {f.snippet}")
    lines.append("")
    lines.append("提醒：靜態掃描只能找出可疑跡象，不能保證 skill 安全；安裝前請人工審查高風險項目。")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-skill-scanner",
        description="安裝前掃描 agent skill 的可疑指示與危險程式碼 (static scanner for agent skills)",
    )
    parser.add_argument("path", help="skill 資料夾，或含多個 skill 的目錄")
    parser.add_argument("--json", action="store_true", help="輸出 JSON")
    parser.add_argument(
        "--fail-on", choices=FAIL_LEVELS, default="high",
        help="任一發現達此嚴重度即以 exit 1 結束 (預設 high)",
    )
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.is_dir():
        print(f"錯誤：路徑不存在或不是目錄：{args.path}", file=sys.stderr)
        return 2

    reports = scan_path(root)
    if not reports:
        print(f"錯誤：在 {args.path} 下找不到任何 SKILL.md", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(
            {"tool": "agent-skill-scanner", "version": __version__,
             "skills": [r.to_dict() for r in reports]},
            ensure_ascii=False, indent=2,
        ))
    else:
        print(_render_text(reports))

    threshold = SEVERITY_ORDER[args.fail_on]
    worst = max(
        (SEVERITY_ORDER[f.severity] for r in reports for f in r.findings),
        default=-1,
    )
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
