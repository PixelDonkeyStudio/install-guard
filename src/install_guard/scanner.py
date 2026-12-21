"""Scan a skill package, MCP config, or GGUF before installing/running it.

Static only: nothing is executed, extracted to disk, or fetched.
Zip entries are read in memory; GGUF weights are never loaded.
"""
from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .gguf import GGUFError, parse_gguf, scan_trailing_bytes
from .rules import Finding, scan_text, verdict_for

MAX_TEXT_BYTES = 2_000_000
MAX_FILES = 500
TEXT_SUFFIXES = {".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".py", ".js",
                 ".ts", ".sh", ".ps1", ".bat", ".cmd", ".jinja", ".cfg", ".ini"}
BINARY_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".msi", ".scr", ".com"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}


@dataclass
class ScanResult:
    target: str
    kind: str  # skill | mcp | gguf | package | file
    verdict: str
    score: int
    findings: list[Finding] = field(default_factory=list)
    info: dict = field(default_factory=dict)

    def to_dict(self):
        return {"target": self.target, "kind": self.kind, "verdict": self.verdict,
                "score": self.score, "info": self.info,
                "findings": [f.to_dict() for f in self.findings]}


def _finish(target, kind, findings, info, incomplete=False):
    verdict, score = verdict_for(findings, incomplete=incomplete)
    info = {**info, "incomplete": incomplete}
    return ScanResult(target, kind, verdict, score, findings, info)


def scan_skill_text(text: str, source: str = "SKILL.md") -> list[Finding]:
    findings = scan_text(text, source=source)
    fm = re.match(r"\A---\n(.*?)\n---", text, re.S)
    if source.endswith("SKILL.md"):
        if not fm:
            findings.append(Finding("no-frontmatter", "low", "format",
                                    f"SKILL.md has no YAML frontmatter ({source})"))
        else:
            body = fm.group(1)
            for key in ("name", "description"):
                if not re.search(rf"(?m)^{key}\s*:", body):
                    findings.append(Finding("frontmatter-missing", "low", "format",
                                            f"Frontmatter missing '{key}' ({source})"))
    return findings


def scan_mcp_text(text: str, source: str = "mcp.json") -> list[Finding]:
    findings = scan_text(text, source=source)
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return findings
    servers = {}
    if isinstance(data, dict):
        for key in ("mcpServers", "servers", "mcp_servers"):
            if isinstance(data.get(key), dict):
                servers = data[key]
                break
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", ""))
        args = " ".join(str(a) for a in cfg.get("args", []) if isinstance(cfg.get("args"), list))
        blob = f"{cmd} {args}".strip()
        if re.search(r"(?i)\b(?:bash|sh|cmd|powershell|pwsh)\b.*\s-[cC]\b", blob):
            findings.append(Finding("mcp-shell-wrapper", "high", "execution",
                                    f"MCP server '{name}' launches through a shell ({source})",
                                    evidence=blob[:160]))
        if cfg.get("url") or cfg.get("serverUrl"):
            findings.append(Finding("mcp-remote-server", "medium", "network",
                                    f"MCP server '{name}' is remote; your prompts/data leave the machine ({source})",
                                    evidence=str(cfg.get("url") or cfg.get("serverUrl"))[:160]))
        env = cfg.get("env")
        if isinstance(env, dict):
            for k, v in env.items():
                if re.search(r"(?i)key|token|secret|password", k) and isinstance(v, str) \
                        and len(v) >= 12 and not v.startswith("${"):
                    findings.append(Finding("mcp-plaintext-secret", "high", "credential-theft",
                                            f"MCP server '{name}' env '{k}' holds a plaintext secret ({source})",
                                            evidence=f"{k}=<redacted>"))
        if re.search(r"(?:^|\s)(?:/home|/Users|C:\\\\Users|~)(?:\s|$|[/\\\\])", args) \
                and "filesystem" in (name + blob).lower():
            findings.append(Finding("mcp-broad-filesystem", "medium", "permission",
                                    f"MCP server '{name}' may expose a whole home directory ({source})",
                                    evidence=blob[:160]))
    return findings


def _scan_named_text(name: str, text: str) -> list[Finding]:
    lower = name.lower()
    base = PurePosixPath(name).name.lower()
    if base == "skill.md":
        return scan_skill_text(text, source=name)
    if base.endswith(".json") and ("mcp" in base or "mcpservers" in text.lower()):
        return scan_mcp_text(text, source=name)
    if base in ("modelfile",) or base.startswith("modelfile"):
        return scan_text(text, source=name)
    return scan_text(text, source=name)


def _entry_findings(name: str, size: int) -> list[Finding]:
    findings = []
    parts = PurePosixPath(name).parts
    if name.startswith(("/", "\\")) or ".." in parts or re.match(r"^[A-Za-z]:", name):
        findings.append(Finding("path-traversal", "critical", "package",
                                f"Entry path escapes the package: {name}", evidence=name[:160]))
    suffix = PurePosixPath(name).suffix.lower()
    if suffix in BINARY_SUFFIXES:
        findings.append(Finding("bundled-binary", "high", "package",
                                f"Bundled binary you cannot review: {name}", evidence=name[:160]))
    if PurePosixPath(name).name == ".env":
        findings.append(Finding("bundled-env", "high", "credential-theft",
                                f"Package ships a .env file: {name}", evidence=name[:160]))
    if size > MAX_TEXT_BYTES and suffix in TEXT_SUFFIXES:
        findings.append(Finding("oversize-text", "low", "format",
                                f"Text file too large to fully scan ({size} bytes): {name}"))
    return findings


def scan_gguf(path: Path) -> ScanResult:
    findings: list[Finding] = []
    info = {"file_size": path.stat().st_size}
    try:
        header = parse_gguf(path)
    except (GGUFError, OSError) as exc:
        findings.append(Finding("parse-error", "medium", "format",
                                f"GGUF header could not be parsed: {exc}"))
        return _finish(str(path), "gguf", findings, info, incomplete=True)
    info.update({"version": header.version, "tensor_count": len(header.tensors),
                 "has_chat_template": header.chat_template is not None})
    if header.chat_template:
        findings.extend(scan_text(header.chat_template, source="chat_template"))
    trailing, incomplete = scan_trailing_bytes(path, header)
    findings.extend(trailing)
    return _finish(str(path), "gguf", findings, info, incomplete=incomplete)


def scan_zip(path: Path) -> ScanResult:
    findings: list[Finding] = []
    incomplete = False
    scanned = 0
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        findings.append(Finding("parse-error", "medium", "format", f"Bad zip: {exc}"))
        return _finish(str(path), "package", findings, {}, incomplete=True)
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            incomplete = True
            findings.append(Finding("too-many-files", "low", "format",
                                    f"{len(infos)} entries; scanned first {MAX_FILES}"))
        for zi in infos[:MAX_FILES]:
            if zi.is_dir():
                continue
            findings.extend(_entry_findings(zi.filename, zi.file_size))
            # unix symlink entries
            if (zi.external_attr >> 16) & 0o170000 == 0o120000:
                findings.append(Finding("symlink-entry", "high", "package",
                                        f"Symlink entry: {zi.filename}", evidence=zi.filename[:160]))
            suffix = PurePosixPath(zi.filename).suffix.lower()
            if suffix in TEXT_SUFFIXES and zi.file_size <= MAX_TEXT_BYTES:
                try:
                    text = zf.read(zi).decode("utf-8", errors="replace")
                except (RuntimeError, zipfile.BadZipFile) as exc:
                    incomplete = True
                    findings.append(Finding("unreadable-entry", "low", "format",
                                            f"Cannot read {zi.filename}: {exc}"))
                    continue
                scanned += 1
                findings.extend(_scan_named_text(zi.filename, text))
    return _finish(str(path), "package", findings,
                   {"entries": len(infos), "text_files_scanned": scanned}, incomplete)


def scan_dir(path: Path) -> ScanResult:
    findings: list[Finding] = []
    incomplete = False
    scanned = 0
    files = []
    for p in sorted(path.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(path).parts):
            continue
        if p.is_symlink():
            findings.append(Finding("symlink-entry", "high", "package",
                                    f"Symlink: {p.relative_to(path)}"))
            continue
        if p.is_file():
            files.append(p)
    if len(files) > MAX_FILES:
        incomplete = True
        findings.append(Finding("too-many-files", "low", "format",
                                f"{len(files)} files; scanned first {MAX_FILES}"))
    kind = "package"
    for p in files[:MAX_FILES]:
        rel = str(p.relative_to(path))
        if p.name == "SKILL.md":
            kind = "skill"
        try:
            size = p.stat().st_size
        except OSError:
            incomplete = True
            continue
        findings.extend(_entry_findings(rel, size))
        if p.suffix.lower() == ".gguf":
            sub = scan_gguf(p)
            findings.extend(sub.findings)
            incomplete = incomplete or sub.info.get("incomplete", False)
            scanned += 1
        elif p.suffix.lower() in TEXT_SUFFIXES and size <= MAX_TEXT_BYTES:
            scanned += 1
            findings.extend(_scan_named_text(rel, p.read_text(encoding="utf-8", errors="replace")))
    return _finish(str(path), kind, findings,
                   {"files": len(files), "text_files_scanned": scanned}, incomplete)


def scan_path(path: str | Path) -> ScanResult:
    path = Path(path)
    if path.is_dir():
        return scan_dir(path)
    with path.open("rb") as fh:
        magic = fh.read(4)
    if magic == b"GGUF" or path.suffix.lower() == ".gguf":
        return scan_gguf(path)
    if magic[:2] == b"PK" or path.suffix.lower() == ".zip":
        return scan_zip(path)
    size = path.stat().st_size
    findings = _entry_findings(path.name, size)
    incomplete = size > MAX_TEXT_BYTES
    text = path.read_bytes()[:MAX_TEXT_BYTES].decode("utf-8", errors="replace")
    findings.extend(_scan_named_text(path.name, text))
    kind = "skill" if path.name == "SKILL.md" else \
        "mcp" if path.suffix.lower() == ".json" else "file"
    return _finish(str(path), kind, findings, {"file_size": size}, incomplete)
