"""Conservative discovery from bounded implementation files, not README claims."""

from __future__ import annotations

import ast
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from .common import AuditError, canonical, digest, display_path, parse_json
from .safety import SafeRoot, parts

EXCLUSIONS = (
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".security-audit",
    ".pytest_cache",
    ".ruff_cache",
    "*.egg-info",
)
LANGUAGES = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".php": "PHP",
    ".java": "Java",
    ".cs": "C#",
    ".kt": "Kotlin",
    ".swift": "Swift",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".sql": "SQL",
}
FRAMEWORKS = {
    "react",
    "vue",
    "svelte",
    "next",
    "express",
    "fastify",
    "nuxt",
    "flask",
    "fastapi",
    "django",
    "starlette",
    "aiohttp",
}


@dataclass(frozen=True)
class SourceFile:
    relative: str
    text: str
    sha256: str
    size: int

    @property
    def display(self):
        return display_path(self.relative)


@dataclass
class Snapshot:
    root: Path
    files: list[SourceFile]
    profile: dict
    deadline: float


def parse_python(source: SourceFile):
    if source.size > 262_144:
        raise AuditError("AST_LIMIT", "Python AST input exceeds the per-file analysis limit.")
    try:
        tree = ast.parse(source.text)
        for count, _ in enumerate(ast.walk(tree), 1):
            if count > 20_000:
                raise AuditError("AST_LIMIT", "Python AST node budget was exceeded.")
        return tree
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise AuditError(
            "PYTHON_PARSE", "Python source could not be analyzed within supported limits."
        ) from None


def discover(root_path, limits: dict, deadline=None) -> Snapshot:
    deadline = deadline or time.monotonic() + limits["max_seconds"]
    sources, skipped = [], []
    entries_seen = 0
    bytes_seen = 0
    stopped = False

    def skip(relative, reason):
        skipped.append({"path": display_path(relative), "reason": reason})

    with SafeRoot(root_path) as safe:
        root = safe.path
        pending = [""]
        while pending and not stopped:
            relative_dir = pending.pop()
            if time.monotonic() >= deadline:
                skip(relative_dir, "TIME_LIMIT")
                break
            if len(parts(relative_dir)) > limits["max_depth"]:
                skip(relative_dir, "DEPTH_LIMIT")
                continue
            try:
                with safe.directory(relative_dir) as anchor:
                    with os.scandir(anchor) as iterator:
                        entries = []
                        for entry in iterator:
                            entries_seen += 1
                            if entries_seen > limits["max_entries"] or time.monotonic() >= deadline:
                                skip(relative_dir, "ENTRY_OR_TIME_LIMIT")
                                stopped = True
                                break
                            entries.append((entry.name, entry.stat(follow_symlinks=False)))
                for name, metadata in sorted(entries, key=lambda item: item[0]):
                    relative = relative_dir + "/" + name if relative_dir else name
                    if name in EXCLUSIONS or name.endswith((".security-audit", ".egg-info")):
                        continue
                    if time.monotonic() >= deadline:
                        skip(relative, "TIME_LIMIT")
                        stopped = True
                        break
                    try:
                        parts(relative)
                        if (
                            stat.S_ISLNK(metadata.st_mode)
                            or getattr(metadata, "st_file_attributes", 0) & 0x400
                        ):
                            skip(relative, "LINK_REJECTED")
                        elif stat.S_ISDIR(metadata.st_mode):
                            pending.append(relative)
                        elif stat.S_ISREG(metadata.st_mode):
                            if len(sources) >= limits["max_files"]:
                                skip(relative, "FILE_COUNT_LIMIT")
                                stopped = True
                                break
                            remaining = limits["max_total_bytes"] - bytes_seen
                            if remaining <= 0:
                                skip(relative, "TOTAL_BYTE_LIMIT")
                                stopped = True
                                break
                            data = safe.read(relative, min(limits["max_file_bytes"], remaining))
                            bytes_seen += len(data)
                            if b"\0" in data:
                                skip(relative, "BINARY_EXCLUDED")
                                continue
                            try:
                                text = data.decode("utf-8-sig")
                            except UnicodeError:
                                skip(relative, "NON_UTF8_EXCLUDED")
                                continue
                            sources.append(SourceFile(relative, text, digest(data), len(data)))
                        else:
                            skip(relative, "SPECIAL_FILE_REJECTED")
                    except AuditError as error:
                        skip(relative, error.code)
            except (OSError, AuditError):
                skip(relative_dir, "DIRECTORY_UNREADABLE")

    sources.sort(key=lambda source: source.relative)
    languages, frameworks, candidates = set(), set(), set()
    has_manifest = False
    for source in sources:
        if time.monotonic() >= deadline:
            skip(source.relative, "TIME_LIMIT")
            break
        suffix = Path(source.relative).suffix.lower()
        if suffix in LANGUAGES:
            languages.add(LANGUAGES[suffix])
        if Path(source.relative).name == "package.json":
            has_manifest = True
            try:
                data = parse_json(source.text.encode(), limits["max_file_bytes"])
                if not isinstance(data, dict):
                    raise ValueError
                for field in ("dependencies", "devDependencies"):
                    dependencies = data.get(field, {})
                    if not isinstance(dependencies, dict):
                        raise ValueError
                    frameworks.update(set(dependencies) & FRAMEWORKS)
            except (AuditError, ValueError, TypeError):
                skip(source.relative, "MANIFEST_PARSE")
        if suffix == ".py":
            try:
                for node in ast.walk(parse_python(source)):
                    if isinstance(node, ast.Import):
                        frameworks.update(
                            alias.name.split(".")[0]
                            for alias in node.names
                            if alias.name.split(".")[0] in FRAMEWORKS
                        )
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        first = node.module.split(".")[0]
                        if first in FRAMEWORKS:
                            frameworks.add(first)
            except AuditError:
                # The scanner reports Python parse failures separately.
                pass
    if frameworks & {"flask", "fastapi", "django", "starlette", "express", "fastify", "aiohttp"}:
        candidates.add("web-api-needs-entry-point-review")
    document_only = (
        bool(sources)
        and not languages
        and not has_manifest
        and not skipped
        and all(
            Path(source.relative).suffix.lower() in (".md", ".rst", ".txt")
            or source.relative.startswith(".engineering-standards/")
            or Path(source.relative).name in ("LICENSE", "NOTICE", ".gitignore")
            for source in sources
        )
    )
    profile = {
        "name": display_path(root.name),
        "kind": "documentation" if document_only else "source" if languages or has_manifest else "unknown",
        "languages": sorted(languages),
        "frameworks": sorted(frameworks),
        "candidate_capabilities": sorted(candidates),
        "files_scanned": len(sources),
        "bytes_scanned": bytes_seen,
        "complete": not skipped,
        "snapshot_digest": digest(canonical([[source.relative, source.sha256] for source in sources])),
        "skipped": skipped,
        "exclusions": list(EXCLUSIONS),
    }
    return Snapshot(root, sources, profile, deadline)
