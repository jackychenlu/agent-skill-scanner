"""Command-line interface for agent-skill-scanner."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import (
    ARCHIVE_SUFFIXES, SEVERITY_ORDER, ArchiveError, SkillReport,
    apply_baseline, make_baseline, scan_path,
)

FAIL_LEVELS = ("low", "medium", "high", "critical")


def _render_text(reports: list[SkillReport]) -> str:
    lines: list[str] = []
    lines.append(f"agent-skill-scanner {__version__} — 掃描 {len(reports)} 個 skill")
    lines.append("")
    lines.append("總覽 (summary):")
    for r in reports:
        lines.append(
            f"  {r.name:<32} 風險分數 {r.score:>3}/100  等級 {r.level:<8} "
            f"發現 {len(r.findings)} 項"
            + (f"（另有 {r.accepted} 項已接受）" if r.accepted else "")
        )
    for r in reports:
        lines.append("")
        lines.append(f"== {r.name}  ({r.path}) ==")
        lines.append(f"風險分數 score: {r.score}/100   等級 level: {r.level}")
        if not r.findings:
            lines.append("  無新發現 (no new findings)" if r.accepted
                         else "  無發現 (no findings)")
        for f in r.findings:
            loc = f.file if f.line is None else f"{f.file}:{f.line}"
            lines.append(f"  [{f.severity.upper():<8}] {f.rule_id}  {loc}")
            lines.append(f"      {f.message}")
            if f.snippet:
                lines.append(f"      > {f.snippet}")
        if r.not_scanned:
            shown = ", ".join(r.not_scanned[:5])
            more = len(r.not_scanned) - 5
            lines.append(f"  內容沒有檢查 (not scanned): {len(r.not_scanned)} 個檔案："
                         f"{shown}" + (f" …另外 {more} 個" if more > 0 else ""))
    lines.append("")
    lines.append("提醒：靜態掃描只能找出可疑跡象，不能保證 skill 安全；安裝前請人工審查高風險項目。")
    return "\n".join(lines)


def _load_baseline(path: str) -> dict[str, int]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    accepted = data["accepted"]
    if data.get("version") != 1 or not isinstance(accepted, dict) or not all(
            isinstance(n, int) for n in accepted.values()):
        raise ValueError("格式不對")
    return accepted


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-skill-scanner",
        description="安裝前掃描 agent skill 的可疑指示與危險程式碼 (static scanner for agent skills)",
    )
    parser.add_argument("path", help="skill 資料夾、含多個 skill 的目錄，或 .zip / .skill 壓縮檔")
    parser.add_argument("--json", action="store_true", help="輸出 JSON")
    parser.add_argument(
        "--fail-on", choices=FAIL_LEVELS, default="high",
        help="任一發現達此嚴重度即以 exit 1 結束 (預設 high)",
    )
    parser.add_argument(
        "--baseline", metavar="FILE",
        help="只報告這份清單裡沒有的發現（清單用 --write-baseline 產生）",
    )
    parser.add_argument(
        "--write-baseline", metavar="FILE",
        help="把目前全部發現存成已接受清單；請先看過報告再用",
    )
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.is_dir() and not (root.is_file() and root.suffix.lower() in ARCHIVE_SUFFIXES):
        print(f"錯誤：路徑不存在，或不是目錄、.zip、.skill：{args.path}", file=sys.stderr)
        return 2
    if args.baseline and args.write_baseline:
        print("錯誤：--baseline 和 --write-baseline 不能一起用", file=sys.stderr)
        return 2

    # Read the baseline first: a typo must not look like a clean scan.
    accepted: dict[str, int] = {}
    if args.baseline:
        try:
            accepted = _load_baseline(args.baseline)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            print(f"錯誤：讀不了已接受清單 {args.baseline}：{e}", file=sys.stderr)
            return 2

    try:
        reports = scan_path(root)
    except ArchiveError as e:
        print(f"錯誤：{e}", file=sys.stderr)
        return 2
    if not reports:
        print(f"錯誤：在 {args.path} 下找不到任何 SKILL.md", file=sys.stderr)
        return 2

    if args.write_baseline:
        baseline = make_baseline(reports)
        try:
            Path(args.write_baseline).write_text(json.dumps(
                {"version": 1, "accepted": baseline}, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
        except OSError as e:
            print(f"錯誤：寫不了已接受清單：{e}", file=sys.stderr)
            return 2
        print(f"已接受 {sum(baseline.values())} 項發現，存到 {args.write_baseline}。"
              "下次加 --baseline 就只報告新的。", file=sys.stderr)
        accepted = baseline
    apply_baseline(reports, accepted)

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
