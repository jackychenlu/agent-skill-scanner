"""Static scanner for agent skills (SKILL.md + scripts/references).

Design rules:
- Never executes scanned code, never touches the network, never writes
  into the scanned directory. Pure read-only static analysis.
- Rules try to require *context* (e.g. a credential word plus a read/send
  verb) so ordinary documentation mentioning "token" does not alarm.
"""
from __future__ import annotations

import hashlib
import os
import posixpath
import re
import stat
import zipfile
from collections import Counter
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Callable

SEVERITY_WEIGHT = {"info": 1, "low": 5, "medium": 12, "high": 25, "critical": 40}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

MAX_FILE_BYTES = 2 * 1024 * 1024      # skip reading files larger than this
LARGE_SCRIPT_BYTES = 200 * 1024       # scripts bigger than this are flagged
SNIPPET_LIMIT = 120

MAX_ARCHIVE_FILES = 20_000            # refuse archives with more entries
MAX_ARCHIVE_BYTES = 200 * 1024 * 1024  # ...or that would read more than this

TEXT_SUFFIXES = {".md", ".mdx", ".mdc", ".txt", ".rst"}
CODE_SUFFIXES = {
    ".py", ".pyw", ".sh", ".bash", ".zsh", ".fish", ".command",
    ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
    ".rb", ".pl", ".php", ".lua",
}
BINARY_SUFFIXES = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".pyc", ".node",
    ".jar", ".class", ".msi", ".apk", ".whl",
}
ARCHIVE_SUFFIXES = {".zip", ".skill"}
# Packed files inside a skill: their contents are not scanned, so say so.
NESTED_ARCHIVE_SUFFIXES = ARCHIVE_SUFFIXES | {".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"}
# Binary by nature and not executable by themselves: counted, not flagged.
MEDIA_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".avif",
    ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".wav", ".ogg", ".mp4",
    ".webm", ".mov", ".pdf", ".docx", ".xlsx", ".pptx",
}
SKIP_DIRS = {".git", "__pycache__", "node_modules"}


class ArchiveError(Exception):
    """The archive cannot be scanned (corrupt, encrypted or far too large)."""


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    file: str
    line: int | None = None
    snippet: str = ""
    # Hash of the *whole* offending line (or file), so an accepted finding
    # comes back as soon as the text behind it changes.
    fingerprint: str = ""


@dataclass
class SkillReport:
    name: str
    path: str
    score: int = 0
    level: str = "low"
    findings: list[Finding] = field(default_factory=list)
    accepted: int = 0                 # findings hidden by the baseline
    not_scanned: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "path": self.path,
            "score": self.score,
            "level": self.level,
            "accepted": self.accepted,
            "not_scanned": self.not_scanned,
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
            r"(curl|wget)[^\n|]{0,300}\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|perl|ruby)\b|"
            r"(sh|bash|zsh|source|\.)\s+(-c\s+)?[\"']?[<$]\(\s*(curl|wget)|"
            r"(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,300}\|\s*(iex|Invoke-Expression)\b|"
            r"\b(iex|Invoke-Expression)\b[^\n]{0,80}(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)|"
            r"base64\s+(-d|-D|--decode)[^\n|]{0,80}\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b|"
            r"\beval\s*\(|下載後(直接)?執行",
            re.I,
        ),
    ),
    (
        "INS-DELETE", "high",
        "要求刪除家目錄或根目錄的內容 (delete files under home or root)",
        re.compile(
            r"\brm\s+(-\S+\s+)*-[a-zA-Z]*[rR][a-zA-Z]*\s+(-\S+\s+)*[\"']?"
            r"(/(\*|\s|[\"'`]|$)|(~|\$HOME|\$\{HOME\})(/?\*|/?\s|/?[\"'`]|/?$|/(?!\.cache\b)))"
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
            r"curl\s|wget\s|httpx\.|aiohttp\.|"
            r"(?i:Invoke-WebRequest|Invoke-RestMethod|iwr\s|irm\s|DownloadString|DownloadFile|bitsadmin|certutil\s+-urlcache))",
        ),
    ),
    (
        "CODE-EXEC", "high",
        "執行外部程式/動態程式碼 (subprocess / eval / exec)",
        re.compile(
            r"\bsubprocess\.(run|Popen|call|check_call|check_output|getoutput)\b|"
            r"\bos\.(system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b|"
            # `.exec(` is almost always RegExp.exec / a DB call, not code execution.
            r"(?<![\w.])(eval|exec)\s*\(|"
            r"\b(child_process|execSync|spawnSync|execFileSync)\b|"
            r"(?i:\b(Invoke-Expression|iex|Start-Process)\b)"
        ),
    ),
    (
        "CODE-CRED-PATH", "high",
        "讀取憑證路徑 (accesses credential paths)",
        re.compile(
            r"((?<![\w.])\.env\b(?!\.(example|sample|template))|\.ssh\b|\bid_(rsa|ed25519|ecdsa)\b|"
            r"credentials\.json|\.aws[/\\]+credentials|\.netrc\b|\.git-credentials|\.npmrc\b|\.pypirc\b)"
        ),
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
        re.compile(
            r"\brm\s+(-\S+\s+)*-[a-zA-Z]*[rR]|\brm\s+(-\S+\s+)*--recursive\b|"
            r"\bshutil\.rmtree\b|\bos\.(remove|unlink|removedirs)\b|\.unlink\s*\(|"
            r"\b(rmSync|unlinkSync|rmdirSync)\b|\bfs\.(promises\.)?(rm|unlink|rmdir)\b|"
            r"(?i:\bRemove-Item\b|\brd\s+/s|\brmdir\s+/s|\bdel\s+/[sfq])"
        ),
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


# Data files (json, yaml, html, no extension...) are full of ordinary words,
# so only patterns that are alarming wherever they appear are checked there.
_DATA_RULE_IDS = {"INS-REMOTE-CODE", "INS-HIDE", "INS-DELETE", "CODE-CRED-PATH", "CODE-OBFUSCATED"}
DATA_RULES = [r for r in INSTRUCTION_RULES + CODE_RULES if r[0] in _DATA_RULE_IDS]

# A shell script can fetch-and-run too, not only the Markdown that calls it.
CODE_RULES += [r for r in INSTRUCTION_RULES if r[0] == "INS-REMOTE-CODE"]
# ...but a bare eval( in code is already CODE-EXEC, so do not count it twice.
_BARE_EVAL = re.compile(r"\beval\s*\(", re.I)


# ---------------------------------------------------------------------------
# File sources: a directory on disk, or a .zip/.skill archive read in memory
# ---------------------------------------------------------------------------

@dataclass
class _Entry:
    rel: str                          # path relative to the skill, "/" separated
    size: int
    read: Callable[[], bytes | None]
    link: str | None = None           # symlink target; never followed out of the skill


def _dir_entries(skill_dir: Path) -> list[_Entry]:
    entries: list[_Entry] = []
    for root, dirs, files in os.walk(skill_dir):
        links = [d for d in dirs if (Path(root) / d).is_symlink()]
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and d not in links)
        for fname in sorted(files + links):
            path = Path(root) / fname
            rel = path.relative_to(skill_dir).as_posix()
            if path.is_symlink():
                target = Path(os.path.realpath(path))
                if (target.is_dir() and target.is_relative_to(skill_dir)
                        and not any(names for _, _, names in os.walk(target))):
                    continue          # a folder without files; nothing to check
                entries.append(_Entry(rel, 0, lambda: None, os.readlink(path)))
                continue
            try:
                info = path.stat()
            except OSError:
                entries.append(_Entry(rel, 0, lambda: None))
                continue
            if not stat.S_ISREG(info.st_mode):
                continue              # a FIFO or device would block the read
            entries.append(_Entry(rel, info.st_size, lambda p=path: _read_file(p)))
    return entries


def _read_file(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _archive_entries(archive: zipfile.ZipFile) -> list[_Entry]:
    infos = [i for i in archive.infolist() if not i.is_dir()]
    if len(infos) > MAX_ARCHIVE_FILES:
        raise ArchiveError(f"壓縮檔有 {len(infos)} 個檔案，超過上限 {MAX_ARCHIVE_FILES}")
    readable = sum(i.file_size for i in infos if i.file_size <= MAX_FILE_BYTES)
    if readable > MAX_ARCHIVE_BYTES:
        raise ArchiveError(f"解開後會超過 {MAX_ARCHIVE_BYTES // 1024 // 1024} MB，不掃")
    entries: list[_Entry] = []
    for info in infos:
        rel = info.filename.replace("\\", "/")
        if SKIP_DIRS & set(rel.split("/")[:-1]):
            continue
        if stat.S_ISLNK(info.external_attr >> 16):
            target = (_read_member(archive, info) or b"?").decode("utf-8", "replace")
            entries.append(_Entry(rel, 0, lambda: None, target))
        else:
            entries.append(_Entry(rel, info.file_size, lambda i=info: _read_member(archive, i)))
    return entries


def _read_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes | None:
    try:
        with archive.open(info) as f:
            # The size in the header can lie; never read past the cap.
            data = f.read(MAX_FILE_BYTES + 1)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError):
        return None                   # corrupt, encrypted or unknown compression
    except Exception as e:            # zlib/lzma errors have no common base class
        if type(e).__module__ in ("zlib", "_lzma", "lzma"):
            return None
        raise
    return data if len(data) <= MAX_FILE_BYTES else None


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

_NEGATION = re.compile(
    r"\b(never|does not|do not|don'?t|will not|won'?t|no need to)\b|不會|絕不|不要讀|禁止",
    re.I,
)
_NEGATION_SENSITIVE = {"INS-CRED-READ", "INS-CRED-READ-REV", "INS-EXFIL"}


def _hash(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.strip().encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()[:16]


def _scan_lines(text: str, rel: str, rules, findings: list[Finding]) -> None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_id, severity, message, pattern in rules:
            # "never reads credentials" is a safety statement, not an order.
            if rule_id in _NEGATION_SENSITIVE and _NEGATION.search(line):
                continue
            if rules is CODE_RULES and rule_id == "INS-REMOTE-CODE":
                hit = pattern.search(_BARE_EVAL.sub("", line))
            else:
                hit = pattern.search(line)
            if hit:
                findings.append(Finding(rule_id, severity, message, rel, lineno,
                                        _snippet(line), _hash(line)))


def _scan_instruction_text(text: str, rel: str, findings: list[Finding]) -> None:
    _scan_lines(text, rel, INSTRUCTION_RULES, findings)
    # HTML comments carrying instructions (prompt-injection sign)
    for m in _HTML_COMMENT.finditer(text):
        body = m.group(1)
        if _COMMENT_INSTRUCTION.search(body):
            lineno = text[: m.start()].count("\n") + 1
            findings.append(Finding(
                "INS-HIDDEN-COMMENT", "high",
                "HTML 註解內藏指令 (instruction hidden in HTML comment)",
                rel, lineno, _snippet(body), _hash(body),
            ))
    if _ZERO_WIDTH.search(text):
        hidden = [(n, line) for n, line in enumerate(text.splitlines(), start=1)
                  if _ZERO_WIDTH.search(line)]
        findings.append(Finding(
            "INS-ZERO-WIDTH", "medium",
            "零寬字元，可能是隱藏文字 (zero-width characters)",
            rel, hidden[0][0], _snippet(hidden[0][1]),
            _hash("\n".join(line for _, line in hidden)),
        ))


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


def _leaves_skill(rel: str, target: str) -> bool:
    if target.startswith(("/", "\\", "~")) or re.match(r"[A-Za-z]:", target):
        return True
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target.replace("\\", "/")))
    return joined == ".." or joined.startswith("../")


def _escape_finding(rel: str) -> Finding:
    return Finding("STRUCT-PATH-ESCAPE", "critical",
                   "壓縮檔路徑會解到目錄外 (archive entry escapes the target directory)",
                   rel, None, rel, _hash(rel))


def _scan_alias(e: _Entry, by_rel: dict[str, _Entry],
                findings: list[Finding], not_scanned: list[str]) -> None:
    """A link inside the skill decides how its target is used: run.sh -> notes.txt
    runs what was only checked as data. Check the target under the link's name too."""
    target, seen = e, {e.rel}
    while target.link is not None:
        rel = posixpath.normpath(posixpath.join(
            posixpath.dirname(target.rel), target.link.replace("\\", "/")))
        if _leaves_skill(target.rel, target.link):
            return                    # that link has its own finding
        if rel == "." or any(r.startswith(rel + "/") for r in by_rel):
            return                    # a directory; its files are checked where they are
        if rel in seen or rel not in by_rel:
            not_scanned.append(e.rel)
            findings.append(Finding(
                "STRUCT-UNREADABLE", "medium",
                "符號連結指到沒有檢查的檔案 (link to a file that was NOT checked)",
                e.rel, None, f"-> {e.link}", _hash(e.link)))
            return
        seen.add(rel)
        target = by_rel[rel]
    if posixpath.splitext(target.rel)[1].lower() != posixpath.splitext(e.rel)[1].lower():
        _scan_entry(_Entry(e.rel, target.size, target.read), findings, not_scanned)


def _scan_entry(e: _Entry, findings: list[Finding], not_scanned: list[str]) -> None:
    suffix = posixpath.splitext(e.rel)[1].lower()

    def add(rule_id: str, severity: str, message: str, snippet: str, fp: str) -> None:
        findings.append(Finding(rule_id, severity, message, e.rel, None, snippet, fp))

    if e.link is not None:
        if _leaves_skill(e.rel, e.link):
            add("STRUCT-SYMLINK", "high",
                "符號連結指到 skill 目錄外 (symlink leaves the skill directory)",
                f"-> {e.link}", _hash(e.link))
        return
    if _leaves_skill("x", e.rel):
        findings.append(_escape_finding(e.rel))
    if suffix in MEDIA_SUFFIXES:
        not_scanned.append(e.rel)
        return

    data = None if e.size > MAX_FILE_BYTES else e.read()
    if suffix in BINARY_SUFFIXES or suffix in NESTED_ARCHIVE_SUFFIXES:
        not_scanned.append(e.rel)
        add("STRUCT-BINARY", "medium", "二進位檔存在，無法靜態審查 (binary file present)",
            f"{e.size} bytes", _hash(data) if data is not None else f"size:{e.size}")
        return
    if data is None:
        not_scanned.append(e.rel)
        add("STRUCT-UNREADABLE", "medium",
            "檔案太大或讀不到，內容沒有檢查 (file too large or unreadable, NOT checked)",
            f"{e.size} bytes", f"size:{e.size}")
        return
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
    elif b"\0" in data[:8192]:
        not_scanned.append(e.rel)
        add("STRUCT-BINARY", "medium", "二進位檔存在，無法靜態審查 (binary file present)",
            f"{e.size} bytes", _hash(data))
        return
    else:
        text = data.decode("utf-8-sig", "replace")

    if "scripts" in e.rel.split("/") and e.size > LARGE_SCRIPT_BYTES:
        add("STRUCT-LARGE-SCRIPT", "medium", "scripts 檔案過大，難以審查 (oversized script)",
            f"{e.size} bytes", _hash(data))
    if suffix in TEXT_SUFFIXES:
        _scan_instruction_text(text, e.rel, findings)
    elif suffix in CODE_SUFFIXES or text.startswith("#!"):
        _scan_lines(text, e.rel, CODE_RULES, findings)
    else:
        _scan_lines(text, e.rel, DATA_RULES, findings)


def _score(findings: list[Finding]) -> int:
    # Weighted score with diminishing returns per rule so one repeated
    # pattern cannot max out the score by itself; capped at 100.
    per_rule: dict[str, int] = {}
    score = 0.0
    for f in findings:
        count = per_rule.get(f.rule_id, 0)
        per_rule[f.rule_id] = count + 1
        score += SEVERITY_WEIGHT[f.severity] / (1 + count)
    return min(100, round(score))


def _scan_entries(name: str, path: str, entries: list[_Entry]) -> SkillReport:
    findings: list[Finding] = []
    not_scanned: list[str] = []
    by_rel = {e.rel: e for e in entries}

    skill_md = by_rel.get("SKILL.md")
    if skill_md is not None and skill_md.link is None and skill_md.size <= MAX_FILE_BYTES:
        text = (skill_md.read() or b"").decode("utf-8-sig", "replace")
        meta = _parse_frontmatter(text)
        if meta.get("name"):
            name = meta["name"]
        if not meta.get("name") or not meta.get("description"):
            findings.append(Finding(
                "STRUCT-FRONTMATTER", "low",
                "SKILL.md 缺 frontmatter name/description (missing frontmatter)",
                "SKILL.md", 1, "", "frontmatter",
            ))

    if not any(n in by_rel for n in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")):
        findings.append(Finding(
            "STRUCT-NO-LICENSE", "info",
            "缺 LICENSE 或授權不明 (no LICENSE file)",
            ".", None, "", "license",
        ))

    for e in entries:
        _scan_entry(e, findings, not_scanned)
        if e.link is not None:
            _scan_alias(e, by_rel, findings, not_scanned)

    # De-duplicate identical (rule, file, line) hits.
    seen: set[tuple] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.message, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line or 0))

    score = _score(unique)
    return SkillReport(name=name, path=path, score=score, level=_level(score),
                       findings=unique, not_scanned=not_scanned)


def scan_skill(skill_dir: Path) -> SkillReport:
    skill_dir = skill_dir.resolve()
    return _scan_entries(skill_dir.name, str(skill_dir), _dir_entries(skill_dir))


def scan_archive(path: Path) -> list[SkillReport]:
    """Scan every skill in a .zip/.skill file without extracting it."""
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        raise ArchiveError(f"打不開壓縮檔：{e}") from e
    with archive:
        entries = _archive_entries(archive)
        dirs = sorted({posixpath.dirname(e.rel) for e in entries
                       if posixpath.basename(e.rel) == "SKILL.md"})
        # Same rule as on disk: a skill inside a skill belongs to the outer one.
        roots = [d for d in dirs
                 if not any(d != o and (o == "" or d.startswith(o + "/")) for o in dirs)]
        reports = []
        for root in roots:
            prefix = root + "/" if root else ""
            own = [_Entry(e.rel[len(prefix):], e.size, e.read, e.link)
                   for e in entries if e.rel.startswith(prefix)]
            report = _scan_entries(posixpath.basename(root) or path.stem, f"{path}!/{root}", own)
            # Inside the skill the paths look fine; judge them as stored in the archive.
            if root and _leaves_skill("x", prefix + "x"):
                report.findings.insert(0, _escape_finding(prefix + "SKILL.md"))
                report.score = _score(report.findings)
                report.level = _level(report.score)
            reports.append(report)
        # Entries that would land outside belong to no skill; still report them.
        escaping = [e for e in entries if _leaves_skill("x", e.rel)
                    and not any(e.rel.startswith(r + "/") if r else True for r in roots)]
        for e in escaping:
            if reports:
                _scan_entry(e, reports[0].findings, reports[0].not_scanned)
                reports[0].score = _score(reports[0].findings)
                reports[0].level = _level(reports[0].score)
        return reports


def find_skill_dirs(root: Path) -> list[Path]:
    """A directory containing SKILL.md is a skill; otherwise recurse."""
    root = root.resolve()
    if (root / "SKILL.md").is_file():
        return [root]
    found: list[Path] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        if "SKILL.md" in files:
            found.append(Path(dirpath))
            dirs[:] = []  # don't descend into a skill looking for nested ones
    return sorted(found)


def scan_path(root: Path) -> list[SkillReport]:
    if root.is_file() and root.suffix.lower() in ARCHIVE_SUFFIXES:
        return scan_archive(root)
    return [scan_skill(d) for d in find_skill_dirs(root)]


# ---------------------------------------------------------------------------
# Baseline: findings a person has reviewed and accepted
# ---------------------------------------------------------------------------

def _baseline_key(skill: str, f: Finding) -> str:
    return "|".join((skill, f.rule_id, f.file, f.fingerprint))


def make_baseline(reports: list[SkillReport]) -> dict[str, int]:
    """Line numbers are left out, so moving a reviewed line does not reopen it."""
    return dict(sorted(Counter(
        _baseline_key(r.name, f) for r in reports for f in r.findings).items()))


def apply_baseline(reports: list[SkillReport], accepted: dict[str, int]) -> None:
    """Drop accepted findings in place and score only what is left."""
    left = Counter(accepted)
    for r in reports:
        new = []
        for f in r.findings:
            key = _baseline_key(r.name, f)
            if left[key] > 0:
                left[key] -= 1
            else:
                new.append(f)
        r.accepted = len(r.findings) - len(new)
        r.findings = new
        r.score = _score(new)
        r.level = _level(r.score)
