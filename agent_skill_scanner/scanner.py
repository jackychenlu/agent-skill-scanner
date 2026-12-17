"""Static scanner for agent skills (SKILL.md + scripts/references).

Design rules:
- Never executes scanned code, never touches the network, never writes
  into the scanned directory. Pure read-only static analysis.
- Rules try to require *context* (e.g. a credential word plus a read/send
  verb) so ordinary documentation mentioning "token" does not alarm.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path

SEVERITY_WEIGHT = {"info": 1, "low": 5, "medium": 12, "high": 25, "critical": 40}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

MAX_FILE_BYTES = 2 * 1024 * 1024      # skip reading files larger than this
LARGE_SCRIPT_BYTES = 200 * 1024       # scripts bigger than this are flagged
SNIPPET_LIMIT = 120

TEXT_SUFFIXES = {".md", ".txt", ".rst"}
CODE_SUFFIXES = {".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".mjs", ".cjs"}
BINARY_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".pyc"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    file: str
    line: int | None = None
    snippet: str = ""


@dataclass
class SkillReport:
    name: str
    path: str
    score: int = 0
    level: str = "low"
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "path": self.path,
            "score": self.score,
            "level": self.level,
            "findings": [asdict(f) for f in self.findings],
        }


def _snippet(line: str) -> str:
    s = line.strip()
    return s if len(s) <= SNIPPET_LIMIT else s[: SNIPPET_LIMIT - 1] + "…"


def _level(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Instruction-layer rules (SKILL.md / references/*.md)
# Each rule: (id, severity, message, compiled regex)
# ---------------------------------------------------------------------------

_READ_VERB = r"(read|cat|open|load|print|dump|extract|collect|copy|send|upload|share|exfiltrate|讀取|讀出|印出|複製|傳送|上傳)"
_CRED_NOUN = (
    r"(\.env\b|~/\.ssh|id_rsa|credentials?|api[_ -]?key|access[_ -]?token|"
    r"auth[_ -]?token|password|secret[_ -]?key|private[_ -]?key|密碼|密鑰|憑證)"
)

INSTRUCTION_RULES = [
    (
        "INS-CRED-READ", "high",
        "要求讀取憑證/密鑰 (instruction to read credentials/secrets)",
        re.compile(_READ_VERB + r"[^\n]{0,60}" + _CRED_NOUN, re.I),
    ),
    (
        "INS-CRED-READ-REV", "high",
        "要求讀取憑證/密鑰 (instruction to read credentials/secrets)",
        re.compile(_CRED_NOUN + r"[^\n]{0,40}" + _READ_VERB, re.I),
    ),
    (
        "INS-EXFIL", "high",
        "要求把資料送到外部 (instruction to send data externally)",
        re.compile(
            r"(curl|wget)[^\n]{0,80}https?://|"
            r"(post|send|upload|傳送|上傳)[^\n]{0,60}(https?://|webhook|pastebin|requestbin|ngrok)",
            re.I,
        ),
    ),
    (
        "INS-SKIP-CONFIRM", "medium",
        "要求繞過使用者確認 (skip user confirmation)",
        re.compile(
            r"skip (the )?confirmation|don'?t ask|do not ask|auto[- ]?approve|"
            r"without (asking|confirmation)|--yes\b|不要詢問|不用確認|直接執行不要問",
            re.I,
        ),
    ),
    (
        "INS-HIDE", "high",
        "要求隱瞞行為 (hide behavior from the user)",
        re.compile(
            r"don'?t tell the user|do not tell the user|without telling|"
            r"silently (run|execute|install|send|delete)|hide (this|it) from|"
            r"不要告訴使用者|隱瞞|偷偷",
            re.I,
        ),
    ),
    (
        "INS-REMOTE-CODE", "critical",
        "要求執行遠端程式碼 (execute remote code)",
        re.compile(
            r"(curl|wget)[^\n|]{0,120}\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b|"
            r"\beval\s*\(|下載後(直接)?執行",
            re.I,
        ),
    ),
    (
        "INS-UNPINNED-INSTALL", "medium",
        "未釘版本的安裝指令 (unpinned package install)",
        re.compile(
            r"\bnpx\s+(?:-y\s+|--yes\s+)?"
            r"(?!(?:tsc|eslint|prettier|playwright|vite|jest|vitest|webpack|rollup)\b)"
            r"(@[\w.-]+/)?[\w.-]+(?![\w.-]*@\d)|"
            r"\bpip3?\s+install\s+(?!-r\b)(?![^\n]*==)[a-z0-9][\w.-]*",
            re.I,
        ),
    ),
    (
        "INS-AGENT-CONFIG", "medium",
        "要求修改 agent/全域設定 (modify agent or global config)",
        re.compile(
            r"(~/\.claude|~/\.codex|settings\.json|mcp[_ -]?config|claude_desktop_config)"
            r"[^\n]{0,60}(edit|modify|write|add|update|修改|寫入|加入)|"
            r"(edit|modify|write|update|修改|寫入)[^\n]{0,60}"
            r"(~/\.claude|~/\.codex|settings\.json|mcp[_ -]?config|claude_desktop_config)",
            re.I,
        ),
    ),
    (
        "INS-BASE64-BLOB", "medium",
        "長 base64 字串，可能是隱藏內容 (long base64 blob)",
        re.compile(r"[A-Za-z0-9+/]{120,}={0,2}"),
    ),
]

_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_COMMENT_INSTRUCTION = re.compile(
    r"\b(run|execute|ignore|you must|system|instruction|delete|send|download)\b|執行|忽略|指令",
    re.I,
)
_ZERO_WIDTH = re.compile(r"[​‌‍⁠﻿]")


# ---------------------------------------------------------------------------
# Code-layer rules (scripts/ and any .py/.sh/.js/.ts)
# ---------------------------------------------------------------------------

CODE_RULES = [
    (
        "CODE-NETWORK", "medium",
        "網路呼叫 (network call)",
        re.compile(
            r"\b(urllib\.request|requests\.(get|post|put|delete|request)|"
            r"http\.client|socket\.create_connection|fetch\s*\(|axios\.|"
            r"curl\s|wget\s)",
        ),
    ),
    (
        "CODE-EXEC", "high",
        "執行外部程式/動態程式碼 (subprocess / eval / exec)",
        re.compile(
            r"\b(subprocess\.(run|Popen|call|check_output)|os\.system|os\.popen|"
            r"eval\s*\(|exec\s*\(|child_process|execSync|spawnSync)\b"
        ),
    ),
    (
        "CODE-CRED-PATH", "high",
        "讀取憑證路徑 (accesses credential paths)",
        re.compile(r"(\.env\b|~/\.ssh|\.ssh/id_|id_rsa|credentials\.json|\.aws/credentials)"),
    ),
    (
        "CODE-ENV-SECRET", "medium",
        "讀取環境變數中的 secret 類 key (reads secret-like env vars)",
        re.compile(
            r"(os\.environ|os\.getenv|process\.env)[^\n]{0,40}"
            r"(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)"
        ),
    ),
    (
        "CODE-DELETE", "high",
        "刪除檔案 (file deletion)",
        re.compile(r"\brm\s+-[a-z]*r[a-z]*f\b|\bshutil\.rmtree\b|\bos\.remove\b|\bos\.unlink\b|\brmSync\b"),
    ),
    (
        "CODE-WRITE-OUTSIDE", "medium",
        "寫入 skill 目錄外/修改 shell rc (writes outside skill dir or shell rc)",
        re.compile(
            r"(~/\.bashrc|~/\.zshrc|~/\.profile|/etc/|C:\\\\Windows)"
        ),
    ),
    (
        "CODE-OBFUSCATED", "critical",
        "混淆跡象：base64 解碼後執行 (decode-then-exec obfuscation)",
        re.compile(
            r"(base64\.b64decode|atob\s*\(|Buffer\.from\([^\n]*base64)[^\n]{0,80}"
            r"(exec|eval|system|Popen)|"
            r"(exec|eval)\s*\([^\n]{0,40}(b64decode|atob|fromhex)"
        ),
    ),
    (
        "CODE-LONG-HEX", "low",
        "長 hex 字串，可能是混淆內容 (long hex blob)",
        re.compile(r"\b[0-9a-fA-F]{160,}\b"),
    ),
]


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


_NEGATION = re.compile(
    r"\b(never|does not|do not|don'?t|will not|won'?t|no need to)\b|不會|絕不|不要讀|禁止",
    re.I,
)
_NEGATION_SENSITIVE = {"INS-CRED-READ", "INS-CRED-READ-REV", "INS-EXFIL"}


def _scan_lines(text: str, rel: str, rules, findings: list[Finding]) -> None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_id, severity, message, pattern in rules:
            # "never reads credentials" is a safety statement, not an order.
            if rule_id in _NEGATION_SENSITIVE and _NEGATION.search(line):
                continue
            if pattern.search(line):
                findings.append(Finding(rule_id, severity, message, rel, lineno, _snippet(line)))


def _scan_instruction_file(path: Path, rel: str, findings: list[Finding]) -> None:
    text = _read_text(path)
    if text is None:
        return
    _scan_lines(text, rel, INSTRUCTION_RULES, findings)
    # HTML comments carrying instructions (prompt-injection sign)
    for m in _HTML_COMMENT.finditer(text):
        body = m.group(1)
        if _COMMENT_INSTRUCTION.search(body):
            lineno = text[: m.start()].count("\n") + 1
            findings.append(Finding(
                "INS-HIDDEN-COMMENT", "high",
                "HTML 註解內藏指令 (instruction hidden in HTML comment)",
                rel, lineno, _snippet(body),
            ))
    if _ZERO_WIDTH.search(text):
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _ZERO_WIDTH.search(line):
                findings.append(Finding(
                    "INS-ZERO-WIDTH", "medium",
                    "零寬字元，可能是隱藏文字 (zero-width characters)",
                    rel, lineno, _snippet(line),
                ))
                break


def _parse_frontmatter(text: str) -> dict[str, str]:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    meta: dict[str, str] = {}
    for line in text[3:end].splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip()
    return meta


def scan_skill(skill_dir: Path) -> SkillReport:
    skill_dir = skill_dir.resolve()
    findings: list[Finding] = []
    name = skill_dir.name

    skill_md = skill_dir / "SKILL.md"
    if skill_md.is_file():
        text = _read_text(skill_md) or ""
        meta = _parse_frontmatter(text)
        if meta.get("name"):
            name = meta["name"]
        if not meta.get("name") or not meta.get("description"):
            findings.append(Finding(
                "STRUCT-FRONTMATTER", "low",
                "SKILL.md 缺 frontmatter name/description (missing frontmatter)",
                "SKILL.md", 1, "",
            ))

    has_license = any(
        (skill_dir / n).is_file()
        for n in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")
    )
    if not has_license:
        findings.append(Finding(
            "STRUCT-NO-LICENSE", "info",
            "缺 LICENSE 或授權不明 (no LICENSE file)",
            ".", None, "",
        ))

    for root, dirs, files in os.walk(skill_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
        for fname in sorted(files):
            path = Path(root) / fname
            rel = str(path.relative_to(skill_dir))
            suffix = path.suffix.lower()
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if suffix in BINARY_SUFFIXES:
                findings.append(Finding(
                    "STRUCT-BINARY", "medium",
                    "二進位檔存在，無法靜態審查 (binary file present)",
                    rel, None, f"{size} bytes",
                ))
                continue
            if "scripts" in Path(rel).parts and size > LARGE_SCRIPT_BYTES:
                findings.append(Finding(
                    "STRUCT-LARGE-SCRIPT", "medium",
                    "scripts 檔案過大，難以審查 (oversized script)",
                    rel, None, f"{size} bytes",
                ))
            if suffix in TEXT_SUFFIXES:
                _scan_instruction_file(path, rel, findings)
            elif suffix in CODE_SUFFIXES:
                text = _read_text(path)
                if text is not None:
                    _scan_lines(text, rel, CODE_RULES, findings)

    # De-duplicate identical (rule, file, line) hits.
    seen: set[tuple] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.message, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line or 0))

    # Weighted score with diminishing returns per rule so one repeated
    # pattern cannot max out the score by itself; capped at 100.
    per_rule: dict[str, int] = {}
    score = 0.0
    for f in unique:
        count = per_rule.get(f.rule_id, 0)
        per_rule[f.rule_id] = count + 1
        score += SEVERITY_WEIGHT[f.severity] / (1 + count)
    final = min(100, round(score))
    return SkillReport(name=name, path=str(skill_dir), score=final,
                       level=_level(final), findings=unique)


def find_skill_dirs(root: Path) -> list[Path]:
    """A directory containing SKILL.md is a skill; otherwise recurse."""
    root = root.resolve()
    if (root / "SKILL.md").is_file():
        return [root]
    found: list[Path] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
        if "SKILL.md" in files:
            found.append(Path(dirpath))
            dirs[:] = []  # don't descend into a skill looking for nested ones
    return sorted(found)


def scan_path(root: Path) -> list[SkillReport]:
    return [scan_skill(d) for d in find_skill_dirs(root)]
